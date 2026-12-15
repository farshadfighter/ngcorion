# Changelog

## 2.9.6 — 2026-12-15

### Fixed

- **An appliance lists the new release again.** The release server answers over https but names its release files with `http://git.ngcorion.com`, the address Gitea is configured with, and the update check accepted only `https` URLs: every release was skipped without a visible error, so an appliance on 2.9.3 did not list 2.9.4. A file named over plain http is now fetched over https at the same path, on the manifest link and on every redirect; nothing outside git.ngcorion.com is fetched.
- **The IPAM and VMware dialogs wear the same theme as the network scan dialog.** "Add a network" and the vCenter/ESXi connection form drew their own card with `var(--surface, #1c1f24)` — a variable nothing in the app defines — so they fell back to a dark card on a light page, with a thin grey border, no header, no close cross and the actions loose at the bottom. Both now open in one shared dialog frame (`components/shared/Modal.jsx`, `assets/ModalTheme.css`) that draws what the scan dialog draws: a white card, a titled header with a close cross, a scrolling body, a footer divided by a rule with the filled primary action beside the outlined cancel, and the same field, hint and checkbox styling. The two forms keep their fields and their submit behaviour, and lay them out in the scan dialog's two-column grid.

## 2.9.5 — 2026-12-14

### Fixed

- **A discovered virtual machine arrives with everything vSphere knows about it, not just its name.** The collector asked vSphere for properties by their dotted path (`config.hardware.numCPU`, `guest.ipAddress`, `config.uuid`, …) and then read the answer under the short name (`values["config"]`, `values["guest"]`). vSphere answers a property request under the full path it was asked for, so every one of those reads came back empty: the approval queue listed each machine by name alone, with no address, operating system, processor, memory, folder, datacenter or UUID. Each value is now read under the path it was requested with. The same read fixes two smaller things on the host side — the hardware UUID, and the ESXi version and build, which were defined on the host record but never filled.
- **Templates no longer enter the approval queue as machines to manage.** `config.template` was requested but never read, so every template looked like a virtual machine waiting for approval.
- **The approval queue shows the full record of each machine.** A Details button on each row opens every collected fact that does not fit a column — all addresses, MAC, datacenter, folder path, committed storage, VMware Tools state, connection state, ESXi version and both UUIDs — so an operator can decide on the machine rather than on its name.
- **VMware table cells have their padding back, and a stopped or interrupted sync is red again.** Two selectors in the page stylesheet were spelled `vwm-` instead of `vmw-`, so neither rule matched anything: table cells had no padding, and a connection whose sync stopped because the license was full, or was left half-done, showed in the grey of "never synced" instead of red.
- **An update package can be uploaded to an offline appliance again.** `/api/software-update/upload` streams its body to disk and holds its own 8 GB limit while reading, but it was missing from the request-size middleware's set of streamed routes, so a package met the 32 MB JSON limit instead: uploading the roughly 400 MB `.ngcupd` was refused with "Request body too large (max 32 MB)". The route is now exempt like the CVE package, advisory archive and system-backup uploads beside it.

## 2.9.4 — 2026-12-12

### Fixed

- **The VMware approval queue no longer answers 500 after a sync.** Each queued machine is stored with the collector's snapshot as JSON text, but the queue's response shape asked for it as an object, so validating any row a real sync had written raised and the whole list failed — with the count beside it still correct, which is what made it look like a queue that had loaded. The snapshot is now parsed on the field, and a row whose text cannot be read shows no snapshot instead of taking the queue down.
- **A port typed into the vCenter address no longer silently disables certificate trust-on-first-use.** `172.16.200.150:443` in the address field (the port has a field of its own) was accepted by the VMware client, but the certificate probe looked up a host literally named `172.16.200.150:443`, found nothing, and skipped the first-use certificate check without saying so. The port is now separated from the host, and the same split covers `:8443` and leaves an IPv6 literal alone.

## 2.9.3 — 2026-12-11

### Fixed

- **Removed the unused `json-server` frontend development dependency.** This removes the transitive `@tinyhttp` dependency chain that caused the frontend dependency audit to fail.

This replacement includes the verified Windows and Linux inventory-agent installers and the security fixes listed under 2.9.2 below. Upgrade the appliance before deploying these installers; they require the new enrollment precheck endpoint.

## 2.9.2 — 2026-12-11

### Fixed

- **Windows and Linux inventory agents now have a verified installer flow.** The installer collects the appliance origin, enrollment token and optional CA, checks the connection before changing the machine, enrolls the host, and configures automatic startup without requiring an interactive login.
- **Agent enrollment and reporting are more tightly bounded.** Enrollment tokens are checked before installation, real enrollment consumes them atomically, signed reports use the enrolled identity, and agent request bodies are limited to 256 KiB.
- **Delegated operators cannot manage agents or organization-wide settings outside their permitted scope.** Out-of-scope agent mutations return not found, while organization-wide management requires the appropriate administrator permission.
- **Authenticated installer downloads no longer rely on direct browser links.** The web client obtains the server-listed binary through the authenticated API.
- **Validation errors no longer echo submitted objects.** Error responses retain safe field and message information without returning raw submitted values.
- **Licensed administration routes now enforce the active session policy.** Mandatory password changes and MFA enrollment restrictions are applied to license administration after initial setup.
- **Sign-out clears browser application state even when the server is unreachable.** The next sign-in starts in a fresh document rather than retaining the previous user's in-memory state.
- **Security regression coverage was expanded.** API authentication-boundary checks cover all registered routes and the agent, session, scope and validation changes have dedicated tests.

## 2.9.1 — 2026-12-10

### Fixed

- **Every label the eighteen new CIS families put on screen now has its Persian.**
  Sixty-four keys had none, so a Persian screen fell back to the English key: each
  Oracle, MariaDB, PostgreSQL and Redis credential field, the custom benchmark
  page's own words, and the family names themselves. The CIS document names stay
  in Latin, as the families already shipped do.
- **The new CIS modules pass the linter.** Unused imports, f-strings with nothing
  to fill, and two variables assigned and never read; nothing changes at run time.
- **Editing the shared service component no longer drops the page's state.** It
  exported the catalog hook and two link builders beside its components, which is
  what fast refresh refuses; they moved to a module of their own. The target picker
  also stops keeping a second copy of the target a restored device type implies -
  it was already resolved on every render, so the effect only cost a render.
- **A fix the re-audit accepts now reads as passed where the audit stored the
  control as not applicable.** A benchmark that scores none of its controls kept
  saying "for review" after the operator had just fixed one, so the work looked
  like it had not happened. It is the finding the re-audit or the fix's own
  verification accepted, never the absence of one.
- **Active Directory, DNS, DHCP and IIS hardening can arm the device-side rollback
  again.** The guard reached for the Windows module's private executor, which a
  benchmark module's connection does not have, so every run on those four families
  was refused before it changed anything.
- **`hardening_runs.guard_method` holds the longer descriptions.** The column was
  80 characters and the Active Directory one is 92, so that run failed to be
  recorded at all.
- **VMware ESXi hardening 5.5 can be run a second time.** It removed the hardware
  management controller's vmk interface and then failed looking for it again; it
  now finishes when the interface is already gone, as removal is one-way.

## 2.9.0 — 2026-12-10

### Added

- **An asset now records the services it provides, and Auditing and Hardening list
  it under each of them.** A Windows server that runs IIS and DNS was only "Windows
  Server 2022" in the inventory: the pickers decided whether it belonged to the IIS
  or DNS target by reading its name, model and OS, so a machine named `SRV-DC01`
  never appeared under IIS, and the operator had no way to say otherwise.
  - The asset form (add and edit) has a **Provided services** picker: IIS, Active
    Directory, DNS, DHCP, Exchange, SharePoint, SQL Server, MySQL, MariaDB, Oracle,
    PostgreSQL, MongoDB, Redis, Apache, NGINX, Tomcat, Docker and Kubernetes — as
    many per asset as it really runs. The list comes from the audit/hardening
    catalog (`GET /api/targets/services`), so a service the engine cannot audit is
    not offered, and an unknown id is refused with a 422 rather than stored.
  - The recorded services are stored on the asset (`provided_services`, a migration
    with a GIN index) and are authoritative: the audit and hardening pickers list
    the asset under the services the operator recorded, plus the operating system's
    own target (a DNS server is still a Windows Server). An asset with nothing
    recorded keeps the old free-text heuristic, so nothing that worked before is lost.
  - The asset list has a **Services** column, and each service badge links straight
    into the audit form (`/audit?asset=…&device_type=…`) or the hardening wizard
    (`/hardening?mode=fix-all&asset=…&device_type=…`) with that machine and that
    service already chosen.
  - Changing an asset's services is recorded in its change history as the service
    names, not the stored ids.

- **Virtual machines are a service of their own in the audit and hardening pickers.**
  A virtual machine is audited and hardened with its operating system's benchmark —
  there is no separate CIS document for a guest — but it was only reachable by
  picking "Windows Server" or "Linux" and hoping the asset was in the list.
  - A new **Virtual machines** category holds **Windows virtual machine** and
    **Linux virtual machine**, covering the same releases as the operating system's
    own targets. The device types are shared, so a run started from either is the
    same run against the same benchmark.
  - Those two targets list only virtual machines. `GET /api/assets/` takes
    `virtual=true|false`, and an asset counts as a virtual machine when its asset
    type is marked virtual, its type name reads as one (VM, Virtual Machine, Virtual
    Server — how types created before the flag are read), or it carries the BIOS uuid
    written by the VMware sync.
  - The asset rows in the picker carry a VM badge, and `AssetResponse.is_virtual`
    exposes the same answer to the API.
  - The picker now remembers the chosen target by id: "Windows virtual machine" and
    "Windows Server" share their versions, so the device type alone could not tell
    them apart.

- **A Linux audit can now be run against the CIS STIG benchmark.** The uploaded
  `CIS Red Hat Enterprise Linux 8 STIG v2.0.0` (556 controls) and
  `CIS Red Hat Enterprise Linux 9 STIG v1.0.0` (452) documents are a separate
  benchmark family, not another edition of the CIS benchmark: their own numbering,
  their own control set, and checks derived from DISA rules.
  - The audit request takes `benchmark: cis | stig` (default `cis`), and the audit
    form offers it for Linux targets. The host is scored against the STIG document of
    its own release; RHEL 8/9 are the encoded documents and a RHEL-compatible
    distribution of the same major version (Rocky, Oracle, CentOS, Alma) uses the
    matching one. Any other distribution gets a clear error instead of a silent CIS run.
  - A STIG control is scored only when the CIS benchmark of the same release defines
    it identically — same title, same document family — so the check is the CIS check
    rather than an interpretation of it: 200 of 556 controls for RHEL 8. Every other
    control is listed for review with its own identifier (RHEL-08-…/RHEL-09-…) and is
    never scored, because those checks need collectors the Linux audit does not have.
    The session's benchmark label states that split, e.g. "200 of 556 controls
    automated; 356 listed for manual review".
  - RHEL 9's STIG document identifies its rules by STIG id rather than by a CIS section
    number (it numbers them flat, 1.1 … 1.452), so its rules carry that id as their
    section. Its wording is DISA's ("RHEL 9 must …") where the CIS document for the
    same release says "Ensure …", so none of its 452 controls pairs with a CIS control
    yet and all of them are review items. Finishing that document is a collector and
    mechanism job (GDM, UEFI, fapolicyd, PAM faillock options, audit rules), not a
    re-wording: the session label says "0 of 452 controls automated".
  - The collector is derived from the selected document, so a STIG run collects only
    what its own rules read (97 commands instead of 164 for RHEL 8).
  - The CIS benchmark is unchanged: `build_linux_cis_rules`, its rule ids and the
    level filter behave exactly as before.

### Changed

- **Windows hosts outside a domain are scored against their Stand-alone document.**
  The uploaded Windows Server 2019 Stand-alone v4.0.0 (349 controls) and 2025
  Stand-alone v2.0.0 (344) documents were not represented: a standalone server was
  scored against the domain document, whose domain-controller controls and numbering
  are not its own. The audit now reads `Win32_ComputerSystem.PartOfDomain` and, for a
  host that is not a domain controller, selects the Stand-alone set of its release;
  member servers and domain controllers keep the domain document.
  - Each Stand-alone control keeps its own number, level and Automated/Manual status
    and reuses the check of the control it names (the 2025 document drops controls and
    shifts 61 numbers, so a section number is not a shared key).
  - Every Stand-alone control is scored for the host it was written for: the five
    controls the domain document scopes to domain controllers (Print Spooler, the
    anonymous named-pipe list, three privileges) are no longer filtered out.
  - Hardening templates for the Stand-alone sets are re-keyed from the control they
    name, so a renumbered control gets its own fix instead of the domain document's
    control at that number; the parameter map follows the same rule.
  - Fixed in passing: the built-in Administrator rename template was registered under
    2.3.1.3 for every edition, but that number is the blank-password setting in 2008 R2
    and 2016 (the rename is 2.3.1.4 there and 2.3.1.5 in 2012 R2), so hardening those
    editions renamed the account instead of setting the audited value.
  - The result view now reads the section of `WIN-2008R2-…` and `WIN-2019_sa-…` ids
    (the parser assumed a numeric year).

### Changed

- **Apache 2.2 hosts are scored against their own document.** The module carried the
  Apache 2.4 document only, and its two request-size controls used thresholds from an
  older revision (512/1024 bytes). The uploaded 2.2 v3.6.0 document (82 controls) is now
  carried alongside 2.4 v2.4.0 (86 controls), and the server's own version selects one:
  - The 2.2 document numbers section 5 and the TLS controls differently (5.11-5.14 are
    the file-extension, IP-request, listen-address and framing controls; 7.4 is the weak
    SSL-protocol control and 7.10 the TLS 1.0/1.1 one), carries the OWASP Core Rule Set
    control at 6.7 and keeps the tighter LimitRequestLine 512 / LimitRequestFieldSize
    1024 limits. Each control now keeps its own level and Scored/Not Scored status from
    that document (only seven are Not Scored there).
  - The 2.4 v2.4.0 document's request-size limits are the server defaults (8190), so a
    host at the documented value no longer fails; the control title prints the limit the
    document in use sets.
  - The collector now reads the ModSecurity module state and the Core Rule Set, which
    control 6.6 and 6.7 judge (6.6 could never pass before because nothing collected it).
  - The session records the document that scored the host (it always recorded the 2.4
    v2.4.0 label).

### Changed

- **Oracle Database 11g R2 hosts are scored against their own document.** The uploaded
  CIS Oracle Database 11g R2 Benchmark v1.0.0 carries 159 controls, most of them one per
  default-password account (1.1.1-1.1.27), one per sample user (1.2.1-1.2.7) and one per
  package whose EXECUTE must not be granted to PUBLIC (4.1.x, 4.2.x). Each is a rule of
  its own: the account's default-password state, the sample user's presence, the
  package's grant to PUBLIC, the instance parameter, the profile limit, the traditional
  audit option. The document's own controls (the default listener port, local_listener
  over IPC, proxy accounts limited to CONNECT) are implemented too, and the session
  records the 11g document for an 11g host.

- **Oracle Database 12c and 18c hosts are scored against their own documents.** The
  module carried 19c, 23ai and 26ai only and refused anything older, so the uploaded
  12c v3.0.0 (113 controls) and 18c v1.1.0 (115 controls) documents scored nothing. Both
  are now carried, each with its own inventory and numbering:
  - The 12c and 18c documents number a different control set from the newer ones: the
    audit trail is judged option by option (6.1.x on `DBA_STMT_AUDIT_OPTS`, 6.2.x on
    the unified audit policies), the package families are named one control at a time
    (5.1.1.x: network, file system, encryption, Java, job scheduler, SQL-injection
    helper, DBMS_CREDENTIAL), and the 12c document still carries O7_DICTIONARY_
    ACCESSIBILITY and UTL_FILE_DIR. Each control names what it judges, so the check,
    the evidence and the hardening entry are shared with the newer documents where the
    control is the same and only the number, title and designation come from the
    document in use.
  - A host is routed by its release (12c, 18c, 19c, 23ai, 26ai), older releases are
    refused with their own version, and the session records the document that actually
    scored the host.
  - The collector now reads the traditional statement and object audit options and
    `SYS.USER$MIG`, and an empty result set is reported as an empty result ("no public
    links") rather than as a failed collection, which the 12c/18c controls depend on.
  - Every one of the 199 controls across the five documents has a hardening entry.

### Changed

- **VMware ESXi hosts on 6.7 and 7.0 are scored again, each against its own document.**
  The module declared 8.0 and 9.0 only and refused anything older ("This benchmark covers
  ESXi 8 and 9"), so the uploaded ESXi 7.0 v1.6.0 and ESXi 6.7 v1.3.0 documents scored
  nothing. Both are now carried, with their own inventories:
  - The 6.7 (94 controls) and 7.0 (90 controls) documents number a different set from the
    134 the 8.0/9.0 pair carries: they keep the Unity/Guest-Host-Interaction and Autologon
    .vmx settings (22 controls), the DCUI service control, the kernel module list, the
    non-root administrator account and the core-dump collector, and they do not carry the
    hardware/TLS/VMware Tools sections at all. Building them as a delta on the 9.0 list
    would have mislabeled both, so each has its own control table and one canonical key
    per control (the 9.0 number where that document carries the same control, a slug
    otherwise), and the report prints the number, level and Automated/Manual status the
    document in use gives it. A control the 7.0 document marks Manual is reported for
    review, never scored: 29 of the 90 (29 of the 94 in the 6.7 document).
  - The collector now reads the .vmx settings those documents audit (still from a fixed
    whitelist, never the whole file) and the DCUI service state.
  - One control - 7.8 in the 6.7 document, distributed-switch port-level overrides - is a
    vCenter object that the host's SSH connection cannot read; it is reported as not
    evaluated with that reason instead of being guessed compliant.
  - The 8.0 and 9.0 documents share their 134-control list and keep one rule set; a host
    is routed by its release (6.7, 7.0, 8.0, 9.0) and older releases are refused with
    their own version. The session now records the document that actually scored the host
    (the ESXi 9.0 label was recorded for an 8.0 host before).
  - Every one of the 180 controls across the four documents has a hardening entry: 16
    automatic fixes (two new ones for the legacy documents: NTP and the DCUI startup
    policy) and written procedures for the rest.

### Changed

- **Docker is scored against the document that covers the engine it runs, and against
  that document's own numbering.** Four editions are carried — v1.6.0 (engine 20.10),
  v1.7.0, v1.8.0 and v1.9.0 (all three written for engine 26.1) — and the daemon's own
  version selects one: an engine below 26.1 is scored against v1.6.0, 26.1 or later
  against v1.9.0, and an engine older than 20.10 is refused with its own version. The
  module used to declare v1.6.0 while numbering sections 2 and 4 as v1.9.0 does.
  - Sections 2 and 4 are renumbered between editions (v1.8.0 added the devicemapper
    control, which moved 2.7-2.18 up by one; v1.9.0 dropped the Content trust control
    and moved 4.6-4.12 down by one), so a rule now keeps one identity and the report
    prints the number the edition in use actually gives it. The Content trust control
    (4.5 in v1.6.0-v1.8.0), which the module did not carry at all, is added.
  - The `/etc/sysconfig/docker` pair was recorded the wrong way round: 3.21 is the file's
    permissions and 3.22 its ownership in every edition, and the module had them swapped.
  - Each control now carries the level and the Automated/Manual status its own document
    gives it. v1.9.0 marks 23 of its 117 controls Automated — the auditd watches and the
    daemon's file ownership and modes — and the other 94 Manual; the module used to score
    86 of them. A Manual control is still measured and its measured state is reported
    (which containers are privileged, what the daemon's log level is, which files are
    wider than they should be), but the verdict is left to the auditor, as the document
    says the expected state varies by environment. All 118 controls of the four documents
    keep a hardening entry: 49 automatic fixes and 69 written procedures.

### Changed

- **IIS is scored against the document that matches the version the host runs, and against
  that document's own numbering and status.** Three editions are carried — IIS 10 v1.2.1,
  IIS 8 v1.5.0 and IIS 7 v1.8.0 — and the version reported in InetStp selects one: 10.x
  and later against v1.2.1, 8.x against v1.5.0, 7.x against v1.8.0, and anything older is
  refused with its own version. The module used to declare v1.2.0 and score 52 of its 55
  controls; v1.2.1 marks 41 of them Automated and leaves 14 to the auditor, and each
  control now carries the level and status its own document gives it. Sections 1 to 4 are
  numbered the same in all three documents; section 7 is not:
  - the IIS 7 document asks for TLS 1.0 and 1.1 to be *enabled* (7.4–7.6), carries separate
    cipher-ordering controls for IIS 7.0 and 7.5 (7.14, 7.15) and still counts RC2 and
    3DES, which the IIS 10 document dropped before moving the ordering control to 7.12;
  - the IIS 7 and IIS 8 documents carry the iisWasKey control (3.11) that v1.2.1 replaced
    with the two response-header controls; it is scored from the key's own access list,
    which the collector now reads.
  All 62 controls of the three documents keep a hardening entry: 47 automatic fixes and 15
  written procedures, including the fixes the archive documents need (re-enabling TLS 1.0
  and 1.1, disabling RC2 and 3DES).

### Changed

- **NGINX is audited against the v3.1.0 document, which is the one that was uploaded.** The
  module was written for v2.0.0: it numbered 54 controls, scored 52 of them, and carried ten
  that v3.1.0 does not have (WebDAV, gzip, autoindex, core-dump directory, log rotation, the
  two remote-syslog controls, HSTS preload, a PFS-cipher control and the mandatory-access-control
  check). v3.1.0 numbers 44 controls in three levels and marks **every one of them Manual** —
  it leaves the verdict to the auditor because the expected state depends on whether the server
  is deployed as a web server, a proxy or a load balancer. So each control is now reported with
  what was measured on the host (the directive and its effective value per server block, the
  account, the file owners and modes, the SCHANNEL and TLS settings) and nothing is scored:
  the session records the document and the measured state, not a verdict the document does not
  define. Two controls changed meaning with the edition and are implemented from the new text:
  4.1.11 now asks for *secure* session resumption (a shared session cache with the tickets off)
  and 4.1.12 asks for HTTP/3, where the old module asked for resumption to be disabled and for
  HTTP/2. All 44 controls keep a hardening entry: 29 automatic fixes and 15 written procedures.

### Changed

- **The F5 BIG-IP and Juniper Junos sessions name the document they were scored against.** Both
  modules already matched their uploaded documents control for control (30 controls for
  `CIS F5 Networks Benchmark v1.0.0`, 178 for `CIS Juniper OS Benchmark v2.1.0`) but recorded a
  label with no version. Two Junos controls the v2.1.0 document marks Automated were reported
  manually although the configuration carries the answer — 6.14 reads `system
  encrypt-configuration-files` and 6.23 reads `system pic-console-authentication` — and are now
  scored. BIG-IP 1.1.1 (no default root password) is scored from
  `systemauth.disablerootlogin true`; 1.1.2 stays a review item because the document's own audit
  procedure is an attempt to log in with the default admin password, which this product does not
  do.

### Changed

- **MongoDB is scored against the document of the release branch it runs, and with that
  document's own Automated/Manual split.** The three uploaded documents (6 v1.1.0, 7 v2.0.0,
  8 v2.0.0) carry the same 23 controls with the same numbering and the same levels, so one
  rule set serves all three — but the session used to record "CIS MongoDB Benchmark v2.0.0"
  whatever the server ran, and scored all 23 controls. The documents mark 12 of them Manual
  (1.1, 3.1–3.5, 4.5, 5.2, 6.2, 6.3, 7.1, 7.2) and leave the other 11 Automated, so the
  manual ones are now reported with their measured state and the session records the
  document that matches the server (6 → v1.1.0, 7 → v2.0.0, 8 → v2.0.0; a newer branch is
  scored against v2.0.0 and the label says the host runs a newer release).

### New

- **Apache Tomcat is audited and hardened, against the document that matches the release
  on the host.** Five editions are carried — Tomcat 7, 8, 9, 10 and 10.1 — and each one
  keeps its own numbering: 4.8 is catalina.policy in Tomcat 7 and catalina.properties in
  Tomcat 8, and the 10.1 document dropped the SecurityManager control that 7–10 carry.
  The version `bin/version.sh` reports picks the edition, so a 9.0 host is scored against
  the Tomcat 9 document and a 10.1 host against 10.1. CATALINA_HOME/CATALINA_BASE are
  discovered from the running JVM and the usual prefixes, and every control is decided
  from the files themselves: server.xml Connector/Server/Host/Listener attributes,
  conf and per-application context.xml/web.xml/logging.properties, catalina.properties,
  the startup scripts, and the owner/group/mode of each restricted path. Controls the
  older documents call "Not Scored" are evaluated and shown but stay out of the
  percentage, exactly as the document says.
- **Every Tomcat control has a hardening state.** 183 automatic fixes (Connector
  attributes, the shutdown port, permissions, package.access, Host deployment flags, the
  startup `-D` properties, the security listeners) and 126 explicit manual procedures
  with the exact step — no silent gaps. A fix that leaves Tomcat dead after its restart
  is reported as failed, not passed.
- **The hardening guard covers Tomcat.** It resolves the installation on the host first,
  snapshots the concrete configuration files and starts the revert timer before anything
  is written, so a change to a custom prefix is still rolled back.
- **Tomcat appears in the target picker, the scheduling form, the backup/restore flow
  and the session listings** under its own device type; the version is read from the
  host rather than chosen in advance.
- **Exchange Server 2016 is audited against its own document.** The module used to reject a
  15.1 server ("this benchmark covers 2019"). It now carries both editions and picks one from
  the build: CIS Exchange Server 2016 v1.0.0 (50 controls, 1.1-1.18, 2.1-2.21, 3.1-3.11) and
  the existing 2019 set (55). The 2016 document asks for settings the 2019 one does not, so
  the collector gained the POP3 and IMAP4 login type, the UM service start-up mode, the dial
  plan and mailbox-policy settings and the execution policy, plus the pickup-directory
  recipient limit, the audited cmdlet list and OWA basic authentication. Each 2016 control
  has its own remediation command; the client-certificate control is the only manual one.
- **Microsoft SharePoint Server 2016 and 2019 are audited, each against its own
  document.** Two editions are carried — CIS SharePoint 2016 v1.1.0 (38 controls) and
  SharePoint 2019 v1.0.0 (37) — and the farm build selects the one that applies. The
  two documents number section 2 differently (2016 has a separate "prohibit the
  transfer of unsanctioned content" control), so the inventory is keyed by control.
  The collector runs the SharePoint management snap-in over WinRM and reads the farm
  build, every web application (claims, browser file handling, blocked extensions,
  form-digest and antivirus settings), the Central Administration site's bindings and
  IP restrictions, site-collection administrators, the My Site host, the farm
  account's local WSS_* groups, each IIS site's authentication and connection limits,
  and each site's web.config SafeMode/PageParserPaths/WebPartLimits/SafeControls. No
  document, list item or credential is read. Controls whose decision needs the
  organisation's own baseline or a network fact (the blocked-file-type list, the
  diagnostic categories, DMZ placement) are reported with their evidence for review,
  never scored, and every control carries the exact Central Administration path or
  PowerShell step as its remediation.
- **Every family can score a host against its own benchmark edition, the way Windows
  Server always has.** `app/modules/benchmark/versions.py` gives a module an `Edition`
  per supported release: its label, the release line it covers, the sections that
  edition does not carry and the sections only it carries. The engine resolves the
  edition from the dump, applies its delta, and records the edition's label on the
  session — so a PostgreSQL 17 host is scored and reported as PostgreSQL 17, a MySQL
  8.4 host as MySQL 8.4, and a host newer than the newest edition is still scored but
  the label names its own release. Editions now declared: MySQL 8.0/8.4, MariaDB
  10.6/10.11/11.4, PostgreSQL 15/16/17, Redis 7.0/7.2/7.4, Oracle 19c/21c/23ai,
  ESXi 7.0/8.0. Two real deltas ship with them: MariaDB 11.4's
  `require_secure_transport` and MySQL 8.4's retired `mysql_native_password`, each
  with its own fix. A delta is declared only where it has been checked against the
  edition; the rest carry the edition's label and no control difference.
- **Every family added in 2.9 now carries its benchmark's full control set, not a
  sample.** The fifteen new families went from 15–33 controls each to 31–51:
  Oracle Database 27 → 51, PostgreSQL 33 → 48, Cisco NX-OS 24 → 47, Juniper Junos 22 → 41,
  Cisco IOS XR 22 → 42, Redis 24 → 36, MariaDB 23 → 37, PAN-OS 18 → 37, Huawei VRP and
  H3C Comware 19 → 35, VMware vCenter 17 → 34, Check Point Gaia 16 → 33, MikroTik 17 → 33,
  F5 BIG-IP 15 → 31, Exchange Server 17 → 31. Each new control has its own collection
  command, its evidence, its remediation and a hardening state; the ones that need a
  decision a dump cannot make are explicit manual entries rather than silent gaps.
- **A registry-wide coverage test holds every module to the same invariants.** Every
  check has a hardening state (automatic or explicitly manual), every id is unique, every
  module names its benchmark, every family the target picker offers reaches a module, every
  module appears in the picker, and every rule reads a section its collector actually
  produces — a check that could never run now fails the suite instead of the audit.
- **VMware vCenter Server Appliance is audited.** A new `vcenter` family reads the
  appliance's own configuration over SSH (the root shell, after `shell.set --enabled
  true`): the release, sshd (root login and password authentication), NTP and remote
  syslog, vpxd.cfg and its mode, the STS session timeout, the machine SSL certificate
  (expiry and whether it is still VMware's own issuer), the service-control status and
  the file modes. SSO policy, firewall, backup and updates are manual with the exact
  VAMI step. No key or secret is read. The existing `vmware` inventory sync is
  unchanged.
- **An organisation can add its own benchmark.** A national or sector requirement is
  written as a benchmark for one device family: each check is one regular expression
  over one collected section, and its compliant state is the pattern being present or
  absent. The checks become ordinary rules, so they are scored, filtered by level and
  reported next to the standard ones; a section that was not collected is reported as
  not evaluated, never as compliant. The form rejects a bad regex, an unknown section
  token, severity or level at save time. New page under Remediation → Organisation
  benchmarks (`/api/custom-benchmarks`); every change is written to the audit trail.
  Custom checks are audit-only: they have no automatic fix.
- **Microsoft Exchange Server is audited.** A new `exchange` family over WinRM runs the
  Exchange management cmdlets on the server and reads its own sections: the release,
  SCHANNEL TLS 1.0/1.1/1.2, receive and send connectors (TLS required, anonymous relay),
  the OWA/ECP/ActiveSync virtual directories (authentication methods, HTTPS URLs), the
  malware transport agent, administrator audit logging, Organization Management
  membership and SMB signing. No mailbox content, connector credential or certificate is
  read. Remediation is manual with the exact Exchange shell command.
- **Juniper Junos, Palo Alto PAN-OS, F5 BIG-IP, Check Point Gaia, Huawei VRP, H3C
  Comware and MikroTik RouterOS are audited.** Each runs over SSH through the shared
  network-CLI connector (host key pinned first, a CLI error recorded as a failed
  section) and reads its own configuration form: `set` lines for Junos and PAN-OS,
  `tmsh list` for BIG-IP, clish `set` lines for Gaia, `include`d configuration for VRP
  and Comware, `print` menus for RouterOS. The checks cover the supported release, the
  management services (SSH versus telnet/HTTP/API), accounts and their passwords, AAA
  and password policy, syslog and NTP, SNMPv1/v2c communities versus SNMPv3, the login
  banner and session timeout, discovery protocols, unused ports and management access
  control. Password hashes and SNMP community strings are never stored. Remediation is
  manual with the exact vendor commands, because no guard can roll a network change
  back yet.
- **Cisco NX-OS and IOS XR are audited.** Two network families over SSH with netmiko
  (no shell): the host key is pinned before the credentials are sent, and a CLI error is
  recorded as a failed section rather than an empty one. NX-OS covers the release, SSH
  versus telnet, the HTTP servers, AAA, local accounts, NTP and its authentication,
  syslog, SNMPv1/v2c communities versus SNMPv3, the login banner, exec timeouts, CDP,
  CoPP, the boot image and management ACLs. IOS XR covers the same surface with IOS XR's
  own configuration blocks, including the secret type (a type 7 secret is flagged) and
  the management plane. Every remediation is manual with the exact commands: no guard
  can roll a switch or router change back yet.
- **Windows Server 2012 and 2012 R2 are audited again.** Builds 9200 and 9600 were
  scored as "unknown" and fell back to the 2025 rule set. Each now has its own gate
  (`win_2012`, `win_2012R2`) and its own rule ids, scored against the controls the 2012
  and 2012 R2 benchmarks share with 2016; the session's benchmark label says so and
  names the 2012-specific checks as not included, rather than implying they ran. Both
  are in the target picker.
- **Oracle Database is audited and hardened against the CIS Oracle Database Benchmark.** A
  new `oracle` family reaches the database over SSH with `sqlplus`; the password is the
  line sqlplus reads at its CONNECT prompt on standard input, so it never reaches a
  command line, the process list, an environment variable or a file. The audit covers
  the release, the process account, instance authentication (remote OS authentication,
  the password file, O7 dictionary access, case-sensitive logon, failed-login limit),
  the DEFAULT profile's password and session limits, auditing (`audit_trail`,
  `audit_sys_operations`, DDL logging), DBA and ADMIN OPTION holders, EXTERNAL accounts,
  the TDE wallet, SQL*Net encryption and checksumming, Oracle home and network-file
  modes, and the listener's administration restrictions. Profile limits are fixed with
  ALTER PROFILE and verified with PASS/FAIL; restart-only parameters, the verify
  function, TDE and SQL*Net are manual.
- **MariaDB is audited and hardened against the CIS MariaDB Benchmark.** A new
  `mariadb` family reuses the MySQL protocol and client but its own MariaDB queries
  (`information_schema.GLOBAL_VARIABLES`, `mysql.user` with MariaDB's columns), so a
  MariaDB server is never asked for the MySQL 8 tables it does not have. It covers the
  installation and process account, bind address, TLS and `tls_version`, LOCAL INFILE,
  symbolic links, anonymous and passwordless accounts (a `unix_socket` account is not
  an empty password), FILE and SUPER on wildcard hosts, the test schema, the password
  policy plugin, data-directory and option-file modes, the general/slow query logs and
  an audit plugin. Dynamic settings are fixed with `SET GLOBAL` plus a drop-in option
  file and verified with PASS/FAIL; startup-only settings and account removals are
  manual.
- **Redis is audited and hardened against the CIS Redis Benchmark.** A new `redis`
  family (SSH + `redis-cli`) covers the installation (supported release, process
  account), the network surface (protected mode, bind addresses, unix socket and its
  permissions, TLS), authentication (`requirepass` / ACL users, the default user,
  unrestricted `~* &* +@all` users, replication password), dangerous commands
  (renamed commands, DEBUG, modules), persistence and logging, and file permissions.
  The live configuration is read with `CONFIG GET` and the configuration file is read
  as well, so a server that has disabled or renamed CONFIG is still judged on what it
  will load. Settings are fixed with `CONFIG SET` + `CONFIG REWRITE` and verified with
  a PASS/FAIL check; the password reaches `redis-cli` through `REDISCLI_AUTH`, never a
  command line. `rename-command`, TLS, ACL users and the password are manual or
  warned, since each one can cut a client off.
- **PostgreSQL is audited and hardened against the CIS PostgreSQL Benchmark.** A new
  `postgresql` family (SSH + `psql`, so the database port need not be reachable from
  NGCorion) covers installation, directory and file permissions, roles and privileges
  (SUPERUSER, BYPASSRLS, replication, SCRAM password storage, PUBLIC CREATE), the
  authentication methods in `pg_hba.conf` (trust / password / md5 / catch-all entries),
  connection settings (SSL and minimum TLS version, listen addresses, timeouts) and
  logging. Settings are fixed through `ALTER SYSTEM` with a reload and verified by
  reading the value back; `pg_hba.conf`, role privileges and the postmaster's account are
  deliberately manual - a wrong `pg_hba.conf` locks every administrator out. The database
  password reaches `psql` through a temporary `PGPASSFILE`, never a command line.

### Changed

- **The Apache rule set now keeps the v2.4.0 document's own assessment status.** 35 controls
  that v2.0.0 assessed automatically (the section 3 file-permission scans, the section 5
  content and method controls, the whole section 7 TLS block, syslog and log rotation, the
  patch check, AppArmor's confined context) are Manual in the uploaded v2.4.0 document,
  because the expected state depends on the site's own policy. They are still evaluated for
  evidence and still carry their fix, but they are reported for review instead of being
  scored as pass/fail, and the benchmark label names v2.4.0.

### Fixed

- **Windows Server 2008 R2 is scored against its own benchmark.** The archived v3.3.0
  document was uploaded but the host was scored against the 2016 set (and its build,
  7601, was treated as unknown). It now has its own 336-control inventory with the
  document's DC/MS split, 207 registry-backed checks, the 31 audit subcategories, the
  26 firewall settings and 12 explicit manual entries (rename account, logon banner,
  optional subsystems, LAPS, Hardened UNC Paths, EMET). A caption-only dump is also
  read correctly now: "Windows Server 2012 R2" used to resolve to 2012 because the
  space between "2012" and "R2" broke the match.
- **Windows Server 2012 R2 is scored against its own benchmark, and the four newer
  inventories match their documents control for control.** 2012 R2 had no document of its
  own and was scored against the 2016 set; it now has 318 controls in v2.2.0's numbering
  (including the eight user rights whose assignment differs between a domain controller
  and a member server, and the seven opt-in `NG` Next Generation controls, which are
  scored only under FULL). Windows Server 2012 (non-R2) is scored against 2012 R2 and the
  label says so. In 2016/2019/2022/2025, 70–90 registry value names per edition had been
  cut at a PDF line break (`ShutdownWithou`, `DontDisplayLas`, `AllowInputPersonalizati`),
  so those checks read a value that does not exist and always failed; the names are now
  read from the document, 12/5/5/5 controls the documents carry were restored (rename
  account, logon banner, Disable IPv6, the 2016 Device Guard set), and string targets that
  leaked the word "of" (`eq_str 'of 1'`) or accepted 0 where the document says "but not 0"
  are corrected. Per-user (`HKU`) policy is now collected from every loaded hive and is
  compliant only when all of them agree.
- **Windows Server 2019 is audited and hardened against its own benchmark, and 2016/2022
  are no longer the 2025 set relabelled.** 2019 was absent from the target picker and a
  2019 build was mapped to the 2022 gate; the 2016 and 2022 builders returned the 2025
  rule set with a different label (the code said "CIS data pending"), so a control the
  version does not carry was scored non-compliant and a control only that version has was
  never checked. Each version now has its own gate, its own `WIN-<year>-*` section ids and
  its own deltas; a setting a version cannot make is dropped rather than scored fail. A
  build no shipped benchmark covers (2012 R2, 2008 R2) is still scored - against the
  newest set - but the session records which benchmark it actually used instead of
  implying it was the host's own.
- **The Windows set now automates the two DC settings it had left as manual gaps.**
  `SubmitControl` and `NullSessionPipes` were automated in the Active Directory module
  and manual in the Windows module, so the same registry value had two different
  states; both now carry the AD module's fix in the Windows set too.
- **A PostgreSQL fix is only counted when its verification printed PASS.** The
  templates verified with `SHOW <setting>`, which prints the raw value; the hardening
  service needs a PASS/FAIL signal, so every fix would have been reported "fix not
  confirmed" even when it applied. Each setting is now verified with a CASE that prints
  PASS or FAIL, and each `chmod` fix with a mode comparison.
- **Every audit session records the benchmark it was scored against.** `audit_sessions`
  gains `benchmark_version`, set by every family (Windows per version, FortiGate naming
  the host's own FortiOS release, Linux per distribution profile, SQL Server per version,
  Apache and MongoDB their fixed benchmark) and returned by the session API. FortiGate's
  benchmark now names the FortiOS release its rules follow (7.0.x) instead of carrying no
  version at all.
- **Every Windows check now has a defined hardening state.** 203 of the 273 checks are
  auto-fixable (the registry set is generated from the same table the audit reads) and the
  rest carry an explicit manual entry with the check's own guidance, so a fixable-looking
  check no longer answers "no hardening template found". User Rights Assignment is kept
  manual on purpose: rewriting the local security policy's privilege lists from code can
  lock an administrator out of the server.
- **Docker, nginx, IIS, ESXi, MySQL and Kubernetes name the benchmark edition they follow**
  (v1.6.0, v2.0.0, v1.2.0, ESXi 7.0 v1.3.0 / 8.0 v1.0.0, v1.1.0, v1.9.0 kubeadm).

## 2.8.0 — 2026-12-03

### New

- **An operator's reach can be limited to the assets an administrator hands over.** Permissions
  said what a user may do, never on which assets: anyone with auditing or hardening write could act
  on the whole inventory. A user can now be switched from "all assets" (the default, unchanged for
  every existing account) to "limited", where a scope of rules - single assets, static groups,
  zones, locations, owners, and a network range for discovery - is materialised into
  `asset_scope_assets`. A dynamic group is refused on purpose: it would widen the delegation by
  itself as new assets match its rules. The dialog shows the number of assets a rule covers before
  it is saved. The scope is enforced on every route that acts on or returns an asset - the asset
  list, export, search, 360 view, audits of all families, single and batch hardening, Harden All,
  group runs, scheduled jobs, risk, CVE, software, TLS, end-of-life, NOC, topology and
  dependencies - with 404 for an asset outside it, so its existence is not revealed. Discovery
  scans a network rather than an asset, so a limited operator needs a granted network range and
  may scan only inside it. A test reads the application's routes and fails when a route that takes
  an asset id is added without a recorded scope check. A limited operator signs in with a
  credential profile rather than the device's own password - the audit and hardening requests take
  a `credential_profile_id`, and an administrator grants the profiles the operator may use - so the
  scope cannot be bypassed with a password obtained outside the product.
- **The dashboards and the alerts count only what a limited operator may see.** The main dashboard,
  the assets, risk, hardening and audit overviews and the security score now read through the
  scope, so every figure covers the operator's own assets instead of the estate. What cannot be
  attributed to an asset - unknown network devices, system-wide alerts, scheduled jobs, approval
  queues - is left out for them rather than shown as an estate-wide number. Licence use is the
  exception and keeps counting the whole estate: a scoped count could hide that the licence is
  full.
- **The remaining asset-facing modules follow the scope too.** Device backups and restores (list,
  compare, history, manual backup, delete), remediation items and risk acceptances, configuration
  drift, compliance failing assets, syslog messages and their export, hardening runs, asset groups
  (members, counts and the rule preview), architecture findings and inventory agents now read and
  write only through the operator's assets; a restore or a backup of an asset outside it answers
  404. The NOC host list, the compliance pages (standards, requirements, gaps and the check
  map), scheduled jobs (a job outside the scope is 404 and hidden from the list) and the
  benchmark policy figures are scoped too. VMware inventory, IPAM, capacity design, topology
  neighbour discovery, re-running the architecture analysis and "poll every host" are
  organization-wide by nature and answer 403 for a limited operator. An alert
  is visible only when it is about an asset in scope, and acknowledging or resolving one outside
  it answers 404.
- **A report covers only the assets its builder may see.** The asset filter of a report is
  intersected with the scope of the person it is built for, so a scheduled report is scoped like
  one run by hand, and the builder's filter options list only the types, sites, owners, zones and
  assets that appear in that scope.

## 2.7.1 — 2026-12-02

### Changed

- **Worker count and the database pool are settings, not baked into the image.** A larger
  inventory needs more worker processes, and until now the appliance's four were fixed in the
  image, so extra vCPUs went unused. `NGCORION_WORKERS` (default 4) sets the uvicorn worker
  count, `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` (default 20 / 30, per worker) set its database pool,
  and PostgreSQL is started with `POSTGRES_MAX_CONNECTIONS` (default 200) so it accepts
  `workers x (pool + overflow)` connections — the old defaults could already exceed its own
  limit of 100. On the appliance, where there is no shell, a new console item
  ("Performance (workers and database connections)") sets the worker count and the pool sizes it
  implies, then restarts the stack. Recommended values per inventory size (25 to 20,000 assets)
  are now in `docs/fa/ADMIN_GUIDE.md`.

## 2.7.0 — 2026-12-01

### New

- **Hardening refuses a family it cannot undo.** The rule is now the default, not a list of
  exceptions: a family without a device-side rollback does not run unless the operator ticks
  "I understand and want to run it". Active Directory, DHCP, DNS, Docker, Kubernetes, MySQL,
  Sophos, ESXi and IIS are refused by default; Cisco, FortiGate, Linux, Apache, MongoDB, nginx,
  Windows and SQL Server are not. A family added later is covered by the same rule automatically.
- **SQL Server can be put back.** Its `sp_configure` values are captured before the run and
  replayed if the fix fails. Stated plainly everywhere it appears: SQL Server has no timer of its
  own, so this is a revert on failure, not a dead-man switch like IOS's.
- **FortiGate manual fixes now run inside the rollback too.** They change the device like any
  other fix and had been left outside it.

- **The agent can be installed without Go.** Every appliance now carries the built agent and
  hands it out from its own Agent page (`GET /api/agent/download/linux` or `/windows`, with the
  SHA-256 of each file), and every release attaches both binaries next to the OVA. Before this the
  binary only existed as a short-lived CI artifact: the help said "run the installer" but there
  was no installer to run, and the README expected the customer to have a Go toolchain. Offline
  sites matter here — the appliance is often the only host they can reach.

- **Hardening can now be undone.** Every hardening run — one check, a selected batch, or Harden All
  — is wrapped in the device's own rollback. The configuration is saved first, the rollback is
  armed, the changes are applied **unsaved**, the session is dropped and reopened to prove the
  access survived, and only then are the changes kept. If the fresh session cannot be made or the
  change does not apply, the device goes back to its previous configuration by itself. A change
  that closes SSH or the management access is therefore taken back without anyone having to reach
  the device. Each run records why it happened, which rollback was armed, and whether it was kept
  or reverted (`/api/hardening/runs`, with a manual revert while the rollback is still armed).
  Families: Cisco IOS (`configure terminal revert timer`, needs the device's `archive` feature),
  FortiGate (`cfg-save revert`), Linux/Apache/MongoDB/nginx (a timer on the host that survives the
  SSH session), and Windows Server (`secedit` export kept on the host, restored by a detached
  process), and SQL Server (a replayable `sp_configure` snapshot — no timer of its own, so a revert
  on failure rather than a dead-man switch). nginx is validated with `nginx -t` before the reload.
  IIS, ESXi and the other benchmark families have no device-side rollback: those runs are refused
  unless the operator explicitly acknowledges running without it.

### Changed

- `react-router-dom` 7.18.4 → 7.18.7 and `cross-spawn` 7.0.6 → 7.1.2, clearing two React Router
  advisories and a critical command injection. `cross-spawn` comes in under eslint, whose own range
  (`^7.0.6`) admits the fix, so eslint is unchanged.
- **The "back up the device configuration first" checkbox is gone.** The configuration is always
  saved before a change. It was off by default, and a backup is not a rollback: putting it back
  needs the access the change may have just taken away.
- A hardening run now asks **why** it is happening and for how long the device should keep the
  change reversible (10 minutes by default, 5–120).
- Cisco: the fix is no longer saved to `startup-config` before it is verified. The save happens
  only after a fresh connection has proved the access survived.

## 2.6.0 — 2026-11-30

### New

- **VMware inventory sync.** Connects to any number of vCenters and to ESXi hosts no
  vCenter manages (both speak the same vSphere API, so one collector reads either),
  from vSphere 6.5 U3 up. Read-only: nothing is changed on VMware. Virtual machines
  are matched to assets by BIOS uuid first — the identifier a rename, a new address
  and a move to another host leave alone — then by MAC address, address and name. A
  machine already in the inventory has the fields VMware owns refreshed (address,
  hostname, guest OS, its host); the name, type, owner, location and risk level an
  operator set are never overwritten. A machine that is not yet in the inventory
  waits in an approval queue, singly or in bulk, unless the connection is set to add
  new machines straight away. The license's asset limit is counted **before** a sync
  writes anything: a sync that would not fit stops having changed nothing and says
  how many it would have added. Each connection syncs on its own interval under a
  lock, so a scheduled and a manual sync cannot run together; a certificate is
  accepted on first use and a replacement stops the sync until an operator confirms
  it. The queue shows each machine's datacenter, cluster and folder, and can be
  narrowed to one of them — a folder filter includes its subfolders, and the
  dropdowns offer only the values actually in the queue. Virtual machines are
  found through vCenter's own tree, so two machines with the same name in
  different folders are told apart. Page: Assets › Auto Discovery › VMware
  inventory.
- **Inventory agent.** A small program on each machine reports what the machine is
  from the inside — addresses, listening ports, CPU/memory/disk — so the inventory
  stays current without anyone typing it in. It enrols once with a one-time token
  and then signs every request with its own Ed25519 key, valid for five minutes, so
  a captured request cannot be replayed and no port has to be opened towards the
  machine or at the firewall. The agent-sourced ports are kept apart from scanned
  ones, and a port the machine stops listening on is marked closed rather than
  deleted. The binary is in `agent/` (Linux and Windows, standard library only),
  built by CI; `docs/AGENT_PROTOCOL.md` is the wire contract. Page: Assets › Auto
  Discovery › Agent.

- **IP address register.** Add the ranges you have - as many as you have, nested
  if your site is - and the page shows, for each, how much of it is spoken for
  by assets, by reservations (a gateway, a printer) and by the DHCP pool, and
  how much nothing accounts for. Each address is attributed to the most
  specific network that contains it. Three things that no other page shows are
  worked out from what the product already knows: **one address on two assets**,
  **an address no network covers**, and **two networks that overlap**. It is a
  record, not an allocator: NGCorion never hands out an address, and the page
  says "not in the inventory" rather than "free", because a DHCP lease is not
  visible to it. Page: Topology › IP address register.

### Fixed (from testing 2.5.1)

- NOC hosts kept dropping to unreachable and only "Poll Now" brought them back. A
  single SNMP request was sent with a hard-coded 3-second timeout over UDP, so one
  lost datagram marked a healthy device unreachable; a failed write during a sweep
  left the shared session in pending-rollback state and silently lost every host
  after it; and the sweep loop could die while the worker still held its lock, so
  the health page kept reporting "running" while every host's data froze. Requests
  are now retried (`NOC_SNMP_RETRIES`, default 2) with a configurable per-attempt
  wait (`NOC_SNMP_TIMEOUT_SECONDS`, default 5 s); each host is stored in its own
  savepoint, so one failure costs only that host; the loop catches its own errors
  and a supervisor restarts it; the health page checks that polls are actually
  advancing; and "Poll All Now" runs in the background under a sweep lock instead of
  holding the HTTP request open.

### Security

- dnspython 2.9.2 (CVE-2026-128089 in 2.9.0) and opentelemetry-api 1.45.2
  (CVE-2026-126360 in 1.45.1).

## 2.5.1 — 2026-11-13

### Fixed (from testing 2.5.0)

- Devices at 172.17.x.x and 172.18.x.x could not be reached from the appliance: a discovery
  scan of one listed it with no open port and a Windows Server audit over WinRM could not
  connect. Docker inside the appliance used those ranges for itself (docker0 172.17.0.0/16,
  NGCorion's network 172.18.0.0/16), so the packets never left it. Docker now gets a block of
  its own, 100.127.248.0/21 (RFC 6598 shared space): set before Docker starts
  (ngcorion-docker-net.service), and NGCorion's network is made again inside it when needed
  (data stays). **An appliance updated from 2.5.0 moves at its next start: restart it once
  after installing 2.5.1.** A site that uses that block chooses another on the console:
  "Docker's internal address range".
- Discovery and the WinRM audit and hardening refuse an address inside NGCorion's own Docker
  network with a sentence that says so and what to do, instead of a scan that finds nothing or
  "could not connect" (also a scheduled scan, which now fails with that reason).
- A refused WinRM user name or password was reported as a connection failure and tried three
  times, which counts as three failed sign-ins and can lock the account. It is now reported as
  an authentication failure and tried once.

## 2.5.0 — 2026-11-10

2.4.1 was not released on its own; its changes (outbound proxy, OVA only, the security review) are
part of this version.

### New

- Topology > Map in three views. "Your map" is the network as you draw it (Architecture
  Validation checks this one). "Discovered" is only what the devices themselves report over
  LLDP and CDP, arranged in layers by itself (the outside world and firewalls on top) with the
  port written at both ends of each link; nobody draws it. "Compare" lays both on top of each
  other: green where they agree, red where the ports differ, orange where a link is only on
  your map, blue where only the devices report it, grey for a device not in the asset list.
  Every difference is listed with why and one button to settle it: add to my map, correct the
  ports, remove from my map, add as asset, give the device an SNMP credential, or ignore it
  (it stays listed under Ignored and can be listed again). A summary counts what matches and
  what differs; "Discovery coverage" shows which devices report their neighbours and why the
  others do not (not read yet, could not be read, LLDP/CDP off, no SNMP credential).
- Boxes group the devices by location or network zone; "Auto-arrange" lays the map out in
  layers (after asking, as it replaces where devices were dragged); a device never dragged
  takes such a place by itself. "Read now" reads the devices' neighbour tables at once.
- Export of any view as an SVG or PNG picture, or as a draw.io file to edit further.

### Changes

- Links the devices report are no longer put on the map by themselves: your map stays as you
  draw it and Compare shows the rest. Turning "Put the links found on the map automatically"
  on (Topology > Neighbours > Settings) brings the old behaviour back.

### Outbound proxy (prepared as 2.4.1)

- Outbound proxy, under System Configuration > Outbound proxy (system administrators): for
  networks that reach the internet only through a proxy, on the appliance too (before, only
  HTTPS_PROXY in a Docker installation's .env). Address, optional user name and password
  (stored encrypted, never shown), addresses to reach directly, and what uses it: the
  vulnerability and end-of-life feeds (NVD, CISA KEV, EPSS, OSV.dev, endoflife.date), the
  license server and software updates. SMS, webhooks and mail always connect directly.
  "Test" reaches NVD, OSV.dev and the license and release servers with the form's values and
  says what failed (for example the proxy wanting credentials, 407). Changes apply within 30
  seconds without a restart and are recorded in the audit trail. Only plain (CONNECT)
  proxies: a proxy that opens TLS with its own certificate is not supported. Without a
  setting here, HTTPS_PROXY / NO_PROXY in .env work as before; a setting here takes their place.

### Releases

- Releases ship only the OVA (VMware) and the update package; no VHDX or qcow2 any more
  (on Hyper-V or KVM, install with Docker Compose).

### Security (review before 2.5.0: OWASP WSTG, secure coding, live tests of every page)

- FortiGate VDOM discovery (audit and hardening) and the device options of a manual fix signed
  in to a device with the credentials given while needing only read permission; they now need
  write, as running the audit or the fix does.
- The update installer (root) no longer follows a link that the web application put in the
  shared spool (package or request).
- Downloads from the release server follow redirects only within git.ngcorion.com.
- The backend no longer sends a Server header; report CSS values cannot end their string with
  any line break.

### Fixes

- Delivery log: the names of the default alert rules read in Persian.
- Admin and training guides name the menu entry "Backup and software update".
- A device read over LLDP/CDP for the first time confirmed or drew its links only at the next
  read.

## 2.4.0 — 2026-11-10

The last image that has to be deployed: from this version the appliance updates itself.

### New

- Software updates of the appliance, under Administration > Backup and software update >
  Software update (system administrators). Online appliances check the public release
  repository on git.ngcorion.com (by hand, or every day with the alert "New NGCorion version
  available") and download a new version, resuming an interrupted download. Without internet,
  download the `.ngcupd` file from the release page on another computer and upload it.
- Every package is signed (Ed25519; the public key is built into NGCorion) and lists the
  SHA-256 of everything it carries; a changed or foreign package is refused when uploaded or
  downloaded, and checked again by the installer just before it installs.
- Install now or at a set time (the schedule can be cancelled). Needs a valid license, a newer
  version, and the installed version the package requires. The installer
  (ngcorion-updater.service) backs up the database, the files and the current image, loads the
  new image, writes only the files an update may change, restarts and checks the new version's
  health. If anything fails, or the new version is not healthy within 25 minutes, the previous
  version and its database are put back and the critical alert "Software update failed" is
  raised; a restart in the middle of an update does the same.
- "Go back to version …" returns to the state before the last update (data recorded since
  then is lost). Every step is in the update history and the audit trail; the console shows
  the installer's status.
- Release: the appliance build makes the signed package with the key held in the repository
  secrets; the workflow "Publish update to customers" puts it on git.ngcorion.com.

### Changes

- The certificate of git.ngcorion.com is not checked, as lic.ngcorion.com's (product decision;
  the server sends an incomplete chain). Only that fixed host is fetched; trust comes from the
  signature.
- The menu entry "NGCorion system backup" is now "Backup and software update", with both pages
  as tabs (the administration group keeps seven entries).
- Version numbers with more than one dot (2.4.0) now read whole in Persian.

## 2.3.1 — 2026-10-31

The appliance of 2.3.0 was never built (its tag stays; this is the release with its changes).

### Fixes

- Appliance image: the build copied the appliance's files with `cp -a`, which also gave the
  existing directories /etc, /etc/sudoers.d, /opt and /usr/local/sbin the owner of the
  uploaded copies - the build account's uid (1000), deleted when the image is sealed. In
  2.2.x images these directories therefore belong to an unused uid; 2.3.0's new sudoers
  file made sudo refuse the directory and stopped the build. The files are now copied
  without their owner, existing directories are left alone, and the build fails if anything
  of the system still belongs to the build account or is writable by group or others.
  Deploy the new image (2.2.x appliances: see the admin guide's upgrade section).

## 2.3.0 — 2026-10-31

### Changes

- Online activation and the hourly check failed with CERTIFICATE_VERIFY_FAILED: the license
  server's host sends an incomplete certificate chain (a Let's Encrypt "Generation Y"
  certificate without the cross-signed root), which cannot be changed there. NGCorion no
  longer checks the TLS certificate of the fixed license server (product decision); only
  that server is exempt, and nothing makes it configurable. What makes a license is
  unchanged: every answer must be signed by a key built into the code, for this license and
  this machine. Accepted risk: someone in the network path with their own certificate could
  read the license key and organization token, or block the connection (use an offline
  license on an untrusted network).
- Appliance: the system disk grows to the size of the virtual disk. Enlarge the disk in the
  hypervisor; at the next start (ngcorion-growdisk.service), or at once with the console's
  "Use the whole disk (after enlarging it)", the partition and filesystem grow online.
  Before, the appliance kept using 60 GB whatever the disk's size. The console status shows
  the disk usage.
- Appliance: SSH to the console menu. Off by default; turned on from the hypervisor console
  ("SSH access") with a password and/or public keys, optionally limited to source networks.
  The one account, `ngcadmin`, gets the same menu as the console and nothing else: no shell,
  no remote commands, no sftp/scp, no forwarding or tunnels, no root login. Five wrong
  passwords lock it for 15 minutes; every session and menu action is logged. The SSH
  settings themselves can only be changed on the hypervisor console.
- Appliance console: a missing system tool is reported as a failed command instead of
  ending the menu.
- The console's license server check says what it found: DNS, port, no TLS, an incomplete
  chain (as now; not a failure) or a certificate that is not the server's public one
  (possible interception), instead of "not reachable" for any certificate problem.

## 2.2.2 — 2026-10-31

### Fixes

- An offline license file was installed but did not hold: after a page
  reload the activation screen came back. The server runs several worker
  processes, each with its own copy of the license state, and the file
  reached only the one that took the upload; the others waited for their
  hourly heartbeat. Each worker now notices a change in the license
  storage (an offline license file installed or removed, a new signed
  answer from the license server) and loads it at once, verified again
  (the file by its signature, the answer by its signature, for this
  machine). The same held for an online activation. The license files are
  also replaced whole, so another worker never reads one half-written.

## 2.2.1 — 2026-10-31

### Fixes

- The appliance made no web administrator, so no password chosen at the
  first start (or set with the console's reset) could sign in:
  scripts/init_db.py, which makes the account, still imported the
  network zones model the one zone list removed (2.1.2) and stopped
  before making it; the console's reset then found no `admin`. The
  script no longer seeds zones (the migrations do), the console's reset
  makes `admin` when there is none, and CI makes the administrator in
  the built image as the appliance does and signs in with its password.
- pyasn1 0.6.5 (CVE-2026-119194 to CVE-2026-119197 in 0.6.4).
- Web UI: follow-redirects 1.16.2 (GHSA-mrwp-f3q8-3g9p); minimatch 11 for the
  lint tools (GHSA-g3hv-75wg-m249).
- The conformity and non-conformity of an audit result were wrong: both
  were taken over the module's count of checks while the passed and
  failed counts took every row, so they could add up to more than 100%
  and differ from the score in reports and dashboards. Both are now over
  the scored checks (not applicable, errors, informational checks and
  the checks the benchmark policy makes optional or excludes are counted
  apart, as "not scored"), and the conformity is the session's score.
- dnspython 2.9.0 (CVE-2026-114605 in 2.8.0).

## 2.2.0 — 2026-10-27

### Fixes

- The OVA could not be deployed on ESXi older than 6.7 ("Line 73:
  Unsupported hardware family 'vmx-14'"). It now asks for hardware
  version 13 (ESXi 6.5 and later), the oldest with EFI Secure Boot; the
  VM's compatibility can be upgraded after deployment.
- A user editing their own account (an administrator included) could not
  save a new email or phone: the form sent the unchanged role and
  permissions with it, and the server refuses any change of one's own role
  or permissions. The form no longer sends them for one's own account
  (they are shown read-only), and the server treats an unchanged role or
  permission list as no change.

### Changes

- Storage in the Cisco SAFE checks: a storage network (SAN, iSCSI, NAS) is
  a place in the network of its own ("Storage Network (SAN)", "iSCSI" and
  "NAS" zones are read as it). New checks: storage reachable from users,
  guests, the DMZ or the lab without a firewall (AV-150, with the path),
  storage in a user, guest or DMZ network (AV-151), storage with a single
  path (AV-152). Storage gets these instead of the general server checks,
  so one problem is one finding.
- External networks on the topology: the Internet, MPLS, a WAN or leased
  line, SD-WAN, an LTE/4G backup, a public cloud or a partner's network,
  drawn as clouds ("Add external network") and connected to devices by
  dragging from a port, with the interface, circuit ID, speed and status of
  each connection (new tables topology_clouds and topology_cloud_links,
  API /api/topology/clouds and /api/topology/cloud-links, changes in the
  topology log). They are not assets: not in the inventory, not licensed.
  Architecture Validation reads them: the Internet and a partner are
  outside, MPLS, a WAN, SD-WAN and LTE the WAN, a public cloud the Cloud.
  New checks: a public cloud reaches the inside without a firewall
  (AV-160), WAN or MPLS ends on a switch or a host (AV-161), only one WAN
  connection (AV-162).
- Icons for the external networks (MPLS, WAN, SD-WAN, LTE, public cloud,
  partner) in the topology and the design palette's "External" group. An
  asset type named "WAN", "Leased Line" or "Metro Ethernet" is now the WAN,
  not the Internet; "MPLS VPN", "L3VPN" and "VPLS" are MPLS, not a VPN
  gateway.
- Design templates: "Data Center with SAN (Cisco SAFE)" (a firewall and
  switch pair, hypervisors dual-homed, storage on two SAN fabrics A and B
  reached by the hypervisors only, a management network with a jump host)
  and "Branch with WAN (Cisco SAFE)" (MPLS and LTE on one router, SD-WAN and
  the Internet on the other, a branch firewall pair, dual-homed switches);
  the branch passes the SAFE checks as drawn.
- Topology page at phone width: the toolbar wraps and the side panel goes
  under the map.

- Benchmark policy for all 17 families: the benchmark list and the
  checks to choose from come from each audit module's own rule catalog
  (app/modules/audit_policy/catalog.py), so rules can be set for a
  family before any of its assets is audited (before, only benchmarks
  and checks some audit had reported, in practice Linux). The benchmarks
  view lists every family with its number of checks; "fails on N assets
  now" counts that family's audits only.

- Recommended action for every CVE finding (app/modules/cve/recommend.py):
  a Linux package to upgrade to its fixed version, with the apt-get/dnf
  commands and the advisory (Ubuntu Pro said, and `pro attach`, when the
  fix is only there), a restart when the fixed kernel is installed but not
  running; Windows: the latest cumulative update up to the fixed build,
  with the CVE in Microsoft's Security Update Guide; other products: the
  fixed version in the branch installed (from NVD, to check against the
  vendor), or the vendor's advisory, found among the references by the
  vendor's domain, when no fixed version is known. CISA's required action
  for KEV, and an operating system past its end of life, are said with it.
  Shown in the CVE detail, the remediation item, Asset 360 ("What to do
  first"), the CVE report (new "Upgrade plan" section, a "Recommended
  action" column) and CVE alert emails.
- Per asset upgrade plan: one action per product with the findings it
  closes (to the highest version they need), most urgent first; in the
  findings API as `plan`.
- A CVE known only from a distribution advisory opens its detail with the
  finding and its action instead of "CVE not found".
- A product whose CPE vendor and name are the same reads "Openssl", not
  "Openssl openssl".

- Delivery policy (System > Notifications > Delivery policy), above every
  notification rule: email and SMS each on or off, the least severity sent
  on each (e.g. SMS for Critical only), quiet hours for the rules that set
  none, whether Critical alerts go out in quiet hours, and a daily SMS
  limit. A message the policy holds back is in the delivery log as Skipped
  with the reason; test messages are not held back. The defaults change
  nothing. GET/PUT /api/notifications/policy; changes are in the audit
  trail.
- The password reset code goes by email, SMS or both, as the delivery
  policy says. By SMS it goes to the account's mobile number, in the
  account's language; an account without a number, or no SMS provider,
  gets it by email. The reset pages no longer say the code is emailed.
  Like the email, another account's mobile number can be changed only by
  someone holding every permission that account holds (security review
  finding ATHZ-03, extended to the number).
- SMS provider sms.ir (POST /v1/send/bulk with the account's line number);
  its answer is checked, so a message it refuses (no credit, a line that
  is not the account's) is a failed delivery, not a sent one.
- Time zone picker: each zone with its name in the interface language and
  its current UTC offset, a search box (Persian or English names, city,
  offset such as +03:30), and Asia/Tehran selected when nothing is saved.

## 2.1.2 — 2026-10-24

### Security

Review against the OWASP Web Security Testing Guide (docs/SECURITY_REMEDIATION_CHECKLIST.md, phase 4):

- A user with user management could change the email of another account
  of the same role and take it over with the emailed reset code; only an
  account holding nothing the changer lacks can have its email changed.
- Asset dependencies, security status and the asset views require the
  Asset List permission (they needed only a sign-in).
- Request bodies are limited (32 MB, multipart 64 MB, 413 beyond);
  certificate files to 1 MB.
- License activation no longer returns an unexpected error's text.
- An imported end-of-life catalog keeps only http(s) links.

### Documentation

- The product overview and the training course are printed as PDF with the
  other four documents (scripts/docs_pdf.py) and attached to the appliance
  release; their cover says introduction and training.
- Persian user and admin guides, product overview and training course
  brought up to date: physical and virtual assets, other addresses and the
  SNMP address, a shared IP, one list of network zones with their place in
  the network, risk with hardening impact, the New Backup dialog, the
  restore refusal, monitoring storage, the request size limit, the email
  rule of user management, the OSV.dev proxy, and a training lesson on
  Architecture Validation against Cisco SAFE.

### Changes

- Two assets may have the same IP address (NAT, a virtual address); the
  asset forms say which other assets have it as their IP or as another
  address, since syslog and devices seen at that address are matched to
  only one of them. The create and update API answer it in `warnings`;
  GET /api/assets/ip-in-use is the check.

## 2.1.1 — 2026-10-24

### Fixes

- Restore preview: a device that answers but refuses (no sudo, a missing
  file) showed only "see the server logs"; the reason it gave is shown.
- Full review of every page (desktop and phone width, each tab, every
  New/Add dialog) and of every API call the web UI makes against the
  backend's routes, methods and query limits. Found and fixed:
  - Asset 360 showed the zone of the last risk score, not the asset's;
    scores left on an old zone (e.g. by the zone-list migration) are
    recalculated once at startup (risk/zone_rescore.py), so "Recalculate
    all" is no longer needed after upgrading.
  - Unknown devices and Topology neighbours offered the first asset type
    when none is drawn as the device (a camera became a Firewall); the type
    is chosen by hand then.
  - Untranslated text: "e.g." placeholders of the asset, owner, OS, port,
    location, discovery and CVE forms; the audit result's status and risk
    levels; the notification channels' cards and the send log's subject,
    status and error; port state tooltips; four page names on the
    no-access page.
  - A React key passed inside spread props (Risk, Hardening impact).
  - An SNMP credential that no longer decrypts (SECRET_KEY changed) wrote
    a traceback on every poll for every host; it is one warning per host.
- New Backup: the asset list was empty (it asked the asset API for 500 per
  page, over its limit of 100) and the device type stayed on Cisco whatever
  the asset. GET /api/backups/devices lists every asset with the family a
  backup of it is taken as (told from its type, vendor and system, else its
  last backup); choosing an asset sets the device type, which can still be
  changed. A backup without a type is taken as the detected family; a type
  no backup driver has is refused with a clear message. The New Backup and
  backup view dialogs had no panel or button styles unless Auto Discovery
  had been opened first; they bring their own now, and the view shows the
  device and source by name.
- Architecture Validation checks the topology against Cisco SAFE, and only
  the topology. Most of its checks were about the inventory, backups and
  audits (no IP, no owner, never audited ...), which other modules cover.
  - Rules (rules/safe.yaml, AV-101 to AV-141), by SAFE domain:
    segmentation (an unfiltered path - over active links, past no firewall -
    from the Internet, the DMZ, the guest network, users or a lab to hosts of
    more trusted places; servers and user devices in the wrong place),
    management (the management network reachable without a firewall),
    threat defense at the edge (one edge firewall), availability (one
    Internet connection, single points of failure with the assets they cut
    off, servers and critical assets on one device, single uplinks, links
    down or no longer reported over LLDP/CDP) and visibility (devices not
    in the topology, places unknown).
  - Each asset's place in the network comes from its zone: Network Zones
    has a "Place in the network (Cisco SAFE)" choice, read from the zone's
    name when not chosen ("DMZ" is the Edge, "Internal Server Zone" the Data
    Center).
  - A finding shows what the topology shows: the path, the only link, the
    assets cut off. The page groups findings by check, counts open ones per
    SAFE domain, and lists every check under "What is checked". The report
    has the evidence too.
  - Migration f5a7c9e1b3d4 adds architecture_findings.evidence and
    risk_zones.place, and removes the findings of the retired checks;
    Remediation closes their items as "Architecture Validation no longer
    makes this check", not as fixed.
- Asset icons no longer read the asset's zone as a keyword (a server in
  "Internet / Public" was drawn as an Internet link).
- One list of network zones. Asset List's zones (network_zones) and the
  zones Risk scores (risk_zones) were two lists: a zone set on an asset in
  Asset List ("Data Center", a new "Edge") counted in Risk only when a risk
  zone had the same name, and never in risk filters, asset groups, alert
  rules, report scope or the dashboards, which read the risk profile; a
  zone set in Risk did not show in Asset List.
  - Asset Requirements, Network Zones manages the zones Risk scores, with
    an exposure score (0-100); a change recalculates the zone's assets, a
    zone with assets cannot be deleted. The Excel zones sheet has a Score
    column; the assets' Overview sheet calls the column "Network Zone"
    (the old "Role" header still imports) and refuses a name that is not a
    zone.
  - An asset's zone is the same wherever it is set (asset form, Excel,
    Risk, bulk actions) or read (app/models/asset_zone.py); setting it in
    Asset List recalculates the asset's risk.
  - Migration e3b5d7f9a1c2 moves every Asset List zone into the one list
    ("Internal" is "Internal Server Zone", "External" is "Internet /
    Public"; a new one gets the no-zone score), gives each asset one zone
    (the one changed last where the two disagreed) and drops network_zones.
    Recalculate all risk scores once after upgrading.
- Editing an asset set its last audit date to the day of the edit; the
  date moves only with an audit now.
- Dependencies with published advisories: Pillow 13.0.0 (through
  WeasyPrint), brotli 1.2.1, certifi 2026.10.23, opentelemetry-api 1.45.1;
  frontend follow-redirects, undici, vite, zod and vitest 4.1.12.
- Addresses of a host besides its inventory IP: a FortiGate may be managed
  on one address and answer SNMP or send syslog on another.
  - SNMP: "SNMP address" in the host's SNMP credential (an IP address or a
    host name); polling, LLDP/topology and endpoint discovery use it,
    the asset's IP address when empty.
  - Syslog: an asset has "Other addresses" (Network & System edit; table
    asset_addresses, migration d9f1b3c5e7a8), and syslog from any of them
    is the asset's. Under Syslog, Sources, an address outside the
    inventory can be assigned to the asset it is. An address belongs to
    one asset and is never another asset's IP; each change is in the
    audit trail.
- Asset edit dialogs: a taller form ran under its buttons; it scrolls
  inside now.
- Monitoring storage: how long SNMP metrics are kept (raw, 5-minute,
  hourly, daily) and their disk space were only settable in .env. A
  system administrator sets them under NOC hosts, "Storage" (System
  Configuration section noc_metrics_storage, .env as defaults; changes in
  the audit trail). The panel shows what syslog messages and SNMP metrics
  take against their limits and the disk's free space, and warns when the
  limits allow more than is free; the syslog settings show the space the
  messages take.
- Syslog and NOC metrics storage budgets: the check measured the tables'
  files, which do not shrink when rows are deleted. Once a table had
  reached its budget, every run deleted again - a fifth of the syslog
  messages, up to a million metric rows - until little history was left.
  Both now measure the space the stored rows take (their count and
  average size, with their share of indexes) and delete only the excess,
  oldest first. app/core/table_usage.py.
- Assets: physical and virtual servers could not be told apart. An asset
  type is now physical or virtual ("Runs as"; migration c7e9a1b3d5f6 marks
  types named VM or Virtual ... virtual). An asset of a virtual type must
  name the physical server it runs on: the Add and Location forms say so,
  offer only physical assets, and the API refuses a virtual host. The
  asset types sheet of the Excel file has a "Virtual" column (Yes/No; a
  file without it leaves the types as they are).
- Assets: an asset could not be saved without a serial number, a value or
  the last audit and patch dates. The edit forms sent an empty field as
  "", which the API refused for a date or a number (422) and stored for
  the serial - unique, so the next asset without one failed (500). An
  empty field is now "not set" in the API, the forms and the model, and
  migration b5d7f9a1c3e4 clears stored "" serials. The serial number no
  longer counts toward a complete asset.
- Assets: the last audit date was only ever typed in, and there was no
  last hardening date. Both are kept by NGCorion now: the last audit date
  when an audit of the asset completes, the new last hardening date when a
  hardening change on it succeeds (any family); the migration fills both
  from what already ran. The Add asset form no longer asks for the last
  audit date; the Security & Audit tab shows the last hardening.
- Risk detail, Audit Findings: "Hardening Status" and "Verification
  Status" were always "-" - the table read the audit results, which carry
  no hardening. It now reads GET /api/risk/assets/{id}/findings (risk read,
  like the page): the controls that failed in the audit the score reads,
  failing still or fixed since, with the hardening status (not hardened,
  previewed only, running, applied, failed - the error on hover), the
  verification status (verified, holds and awaiting re-audit, not verified,
  check still fails), the state now, a risk acceptance, and the time of the
  last change. The actual value is configuration from the device: it is
  returned only to who may read that audit (Auditing read, its owner or an
  admin), as before.
- Risk detail, Hardening Impact: the card showed only the number of
  fixed findings, "before" values that were always empty, and a note to
  developers. It now compares, since the audit the score reads, the failed
  controls and the audit risk just after that audit with now, and the risk
  score just before the first change with now, each with its change; says
  how many changes ran (verified, failed) and how many fixed controls still
  count until a re-audit (Cisco, FortiGate); and without a change since the
  audit offers hardening.
- Risk and hardening overview after hardening Linux (and Windows, SQL
  Server, Apache, MongoDB and the benchmark modules): the risk page said
  nothing was fixed by hardening. These services set a fixed finding to
  PASS but wrote no hardening record - only Cisco and FortiGate did - so
  "Fixed by hardening", the hardening factor and the hardening overview
  never saw them; and the risk score counted "fixed by hardening" only
  among findings still failing. Every fix that runs is now recorded
  (commands and output with secret parameters redacted, verified or
  not), and a verified fix counts whether the finding still fails until a
  re-audit or already passes. Fixes run before this version have no
  record; hardening them again or a re-audit brings the pages up to date.
- Advisories update (OSV.dev): "OSV answered HTTP 403 for Ubuntu" said
  nothing about what to do. The bucket is public, so a 403 is about where
  the request comes from: Google, which hosts it, refuses addresses in some
  countries. The message now says so and names the ways around it - a
  proxy (HTTPS_PROXY) or a mirror (OSV_BASE_URL) in .env, or all.zip
  downloaded on another network and imported. Both settings are now in
  .env.example, and a job's error ends its sentence before "The database
  was not changed.".
- Linux over SSH on systemd 257 and later (Ubuntu 25.04+, Debian 13,
  Fedora 42+): every command failed with "Pattern not detected" - the
  software collection, Linux and Apache audits, hardening and the MongoDB
  audit alike. These systems' /etc/profile.d/80-systemd-osc-context.sh
  wraps every prompt in OSC 3008 terminal sequences with a new ID each
  time; netmiko took them for part of the prompt, which then never matched
  again. OSC sequences (also OSC 7 and OSC 133 from terminal
  integrations) are now dropped from everything read, and the prompt is
  read again when they had got into it (app/core/ssh_terminal.py).
- CVE update: the online update (and a package import) failed at "review
  and apply" with "Unexpected error: DataError" when NVD sent a description
  with a NUL character, which PostgreSQL refuses in text, or a CPE
  criterion longer than its column (CPE 2.3 sets no length; NVD has long
  firmware versions and product names). NUL characters are dropped, the
  CPE columns are unbounded text (migration a3c5e7f9b1d2), and short labels
  (status, severity, KEV ransomware) are cut to their width. A failed job
  now names the database's reason, e.g. "DataError (value too long ...)".
- Schedule discovery: saving a new scheduled discovery turned the page
  white and saved nothing. The form sent the empty group-audit fields
  ("" for a group and a credential profile), which the API refused as not
  numbers, and the page then rendered the API's list of errors, which
  crashed it. A discovery sends no audit fields now, and the scheduling
  pages show a refusal as text naming the field.
- Software, "Collect now": every failure said "Could not connect to the
  asset". A Windows password WinRM refused now says the username or
  password was not accepted; WinRM not answering says why (connection
  refused - WinRM not enabled on the port or a firewall -, no answer in
  time, HTTPS certificate not accepted, address not resolved); a failure
  after signing in says the connection worked and gives the reason. The
  server log records the whole error, and the audit trail the reason.
  The SSH connection errors are translated into Persian.
- Software, "Collect now", when the server sends no message of its own:
  the form said only "Could not collect the software list". It now says
  which case it is: the page stopped waiting (the collection may still
  finish), the server could not be reached, or the server answered with
  an error code and no message (a 500 from NGCorion, or a 502/504 from
  the proxy). A database error during a collection no longer turns into
  such a bare 500: the audit trail entry is written on a fresh
  transaction and the reason is returned.
- Every page shows a refused request's own message: the sixteen Redux
  slices that kept the API's error as it came (a FastAPI 422 list, or an
  {error_type, message} object) now keep text, e.g. "name: Field
  required". Before, requirements, NOC hosts, topology, architecture
  validation and design suggestion crashed on such an answer, and the
  others showed nothing.
- A page that crashes while rendering now shows "This page ran into a
  problem" with "Reload page" and "Go back" inside the layout, instead of
  a white window; moving to another page clears it.

### Dashboard

- The dashboard is rebuilt around what to do next, in five rows: the
  security risk score with its six parts (each opens its module) and the
  30-day change of the average asset risk; "Needs action" - assets with
  exploited (KEV) vulnerabilities, critical alerts nobody acknowledged,
  monitored devices not answering, overdue remediation, expired or expiring
  certificates, unsupported software, configuration changed outside NGCorion
  this week, failed scheduled jobs, a failed backup of NGCorion and requests
  waiting for your approval, only those above zero, each opening the
  filtered list; coverage (audited, backed up, monitored); 90-day trends of
  risk and compliance; and the ten riskiest assets with the factor that adds
  most to each score.
- Each part comes from the modules the user may read, so an account with
  only some modules still gets a dashboard of those.
- The asset count is now the whole inventory (it counted only assets with a
  risk score). The module tiles, "Compliance vs Hardening" and the second
  risky-assets table are gone.
- The trends take every asset's latest value at each point, so an asset
  audited ten times counts once.
- Alerts can be filtered to critical ones ("Critical only", or
  `?severity=critical`), and Remediation opens a view from the address
  (`?view=overdue`).
- New endpoint `GET /api/dashboard/overview`.

### Assets overview

- Rebuilt around the state of the inventory: assets added in the last 7
  and 30 days, license use and unknown devices NOC saw on the network;
  missing details (no owner, IP address, operating system, location, or a
  risk zone never chosen); coverage by audits, configuration backups, SNMP
  monitoring and end-of-life data; the mix by type, vendor, operating
  system, status and zone; and the assets added last.
- Every figure, card and bar opens the asset list filtered to what it
  counts. The asset list reads its filters from the address
  (`?missing=owner|ip|os|location`, `?type=`, `?vendor=`, `?os=`,
  `?status=`, `?added=<days>`) and shows each as a chip that removes it.
- New endpoint `GET /api/dashboard/assets` (asset list read access; the
  coverage of other modules and the unknown devices need their own).

### Risk overview

- Rebuilt around what builds the risk and where it sits: assets per level,
  the average score, incomplete scores and assets with exploited
  vulnerabilities; the average points each of the seven factors adds to
  the scores and its share, each factor opening the page where it is
  fixed; assets per zone and level; 90 days of the average score and of
  the critical and high assets (from each asset's latest score at every
  point); why scores are incomplete, with the action that fixes each; and
  the ten riskiest assets with their main factor. The confidentiality and
  level donuts and the monthly bar trend are gone.
- Risk of assets reads `?level=`, `?zone=` and `?incomplete=1` from the
  address, which every figure and matrix cell uses, and shows each as a
  chip that removes it.
- New endpoint `GET /api/dashboard/risk` (risk read access).

### Hardening overview

- Rebuilt in five parts, counting only changes that ran (previews left
  out): figures (success rate - "Hardening Score" was this, under a
  misleading name -, changes made - "Applied Policies" counted actions -,
  changes in the last 30 days, assets hardened and never hardened, failures
  not made good since, pending); needs attention (failed changes with the
  device's error, a link to the backups taken before the change and "Try
  again"; changes not verified or whose control still fails; assets hardened
  since their last audit); controls still failing in each asset's latest
  audit with no fix, with links to their remediation items and to hardening;
  the impact (findings fixed, and the average risk of assets hardened in the
  last 90 days before their first change and now); and the reach (by asset
  type and benchmark level, latest changes). The duplicate "Automation
  Success Rate" card is gone.
- Missing controls are taken from each asset's latest audit only (an old
  audit's failures counted before).
- Run hardening opens a wizard from the address
  (`?mode=fix-unsuccessful`, `?mode=fix-all`), and Remediation starts with
  a search (`?q=`).
- New endpoint `GET /api/dashboard/hardening` (hardening read access).

### In-app help

- A help button ("?" in the header, or the "?" key) on every page opens that
  page's help beside it: a summary, then foldable sections - main tasks step
  by step, an example with real values, what the statuses mean, who may do
  what, what to take care of, common problems and links to related pages -
  with a search inside the help. Every menu page has it, in Persian and in
  English; it ships with the product and works offline.
- The sidebar opens one group at a time: opening a group closes the one that
  was open, and going to a page (from the menu, the search, an alert's link
  or Back) opens that page's group. The group of the current page can be
  closed too.
- The global search finds help sections too and opens the page with its help
  at that section (`?help=<section>` in the address, so it can be shared).
- Header and phone-width fixes: the license badge no longer clips beside the
  search box, the header steps down below 1280px instead of overlapping, four
  pages no longer scroll sideways on a phone, and "Clear history" on Run
  audits no longer covers "New audit".

### API keys

- New tab Administration → Users → API keys (system administrators): keys
  other systems (SIEM, CMDB, scripts) call the API with, as
  `Authorization: Bearer ngk_…`. The token is shown once; only the SHA-256 of
  its secret is stored.
- Each key acts as its own service account whose permissions are the key's
  access (read, or read and write, per module), so every permission and
  ownership rule applies and everything it does is in the audit trail under
  that account. A key never gets user management or credential profiles,
  only reads hardening, device backups, system settings and logs, never
  deletes and is never an administrator.
- Every key has an end date (90 days by default, 365 at most) and can be
  limited to some addresses; renewing replaces the secret at once, revoking
  is final. New alert event "API key expires soon".
- Service accounts are kept out of the user list, alert and report
  recipients and owner pickers, cannot sign in with a password and cannot
  be edited from the users page.

### Global search

- A search box in the header of every page ("/" or Ctrl+K): assets by name,
  host name, address, MAC in any notation, serial number, model or OS; CVE
  ids; unknown devices on the network; remediation findings; TLS services;
  software; asset groups; users; reports; and the menu's own pages. Arrow keys
  and Enter open a result; Persian digits are understood.
- Each kind of result appears only for users who may read its module, and
  reports only among those the archive shows them.
- The CVE page opens a CVE from `?cve=`; the software, asset group, report
  archive and user pages take their search from `?q=`.

### TLS certificates

- New tab Security assessment → Vulnerabilities (CVE) → TLS certificates: the
  certificate every TLS service of the assets presents (web, device
  management, LDAPS, mail …), read with a plain TLS handshake on the usual TLS
  ports and on the open ports discovery saw with a TLS service; no credentials,
  nothing changes on the device. Automatic every 24 hours, or on request.
- Each certificate is checked for expiry (expired; expiring within 30 days by
  default), trust (self-signed or an unknown issuer; the organisation's own
  CAs can be trusted), the asset's host name, weak keys (RSA under 2048 bits)
  and signatures (SHA-1, MD5), and whether the service still accepts TLS 1.0
  or 1.1.
- Services can be added by hand (another port, or a site with its own name
  sent in the handshake) and turned off when they are not the organisation's.
- Problems open remediation findings (source "TLS certificates": expired high,
  untrusted / weak / old protocol medium, another name low) that close by
  themselves after the fix, raise the vulnerability factor of the risk score,
  and have two alert events (certificate expired, expiring soon). The asset
  page lists its services; new report "TLS certificates" (PDF and Excel).
- Remediation titles on the asset page are now translated like on the
  remediation page.

### End of life

- New tab Assets → Software → End of life: until when the vendor still ships
  security fixes for the operating system, firmware and server software of
  every asset, from endoflife.date (24 products, among them Ubuntu, Debian,
  RHEL and its rebuilds, SUSE, Windows Server, Windows, FortiOS, Cisco IOS XE,
  VMware ESXi, SQL Server, PostgreSQL, MySQL, MongoDB, Apache, nginx,
  Kubernetes and Docker Engine). Status per component and asset: unsupported,
  paid extended support only, ending within the warning period (180 days by
  default), supported, not in the catalog.
- The catalog ships with NGCorion and works offline; an administrator updates
  it from endoflife.date, imports a file (another NGCorion's export or a saved
  endoflife.date answer) on a closed network, and adds products of their own
  for what endoflife.date does not track. A date can also be entered by hand
  for a device that has no software inventory.
- Unsupported software opens remediation findings (source "End of life": high,
  or medium with paid extended support only) that close by themselves after
  the upgrade, raises the vulnerability factor of the risk score, and has two
  alert events (past the end of support, support ending soon). The asset page
  shows the vendor support of its components; new report "End of life" (PDF
  and Excel).
- Dates inside alert details and other sentences from the server now read in
  the UI's calendar (Persian dates in Persian).

### Production image start

- The image compiled with Cython failed to start (a plain method on a request
  model of the compliance module); fixed, and a test now keeps request models
  free of plain methods.

### Compliance with standards

- New page Remediation & hardening → Compliance with standards: how far the
  latest audits meet PCI DSS 4.0, ISO/IEC 27001:2022 and NIST SP 800-53 Rev. 5,
  for every asset or one asset group, with a score per standard and per
  requirement, coverage, and the gaps (failing checks, the most urgent first,
  with the assets that fail them).
- Every check of the 17 audit modules is put in security domains from its
  title (about 94% of the 2,044 checks land in at least one); a requirement is
  evidenced by the checks of its domains, of narrower topics (e.g. lockout after
  failed logons) or by check number. An administrator can correct the domains
  of a check. Results the benchmark policy makes optional or excludes do not
  count.
- Requirements no check covers are assessed by hand (met, partly met, not met,
  with a note and a validity date); a requirement with audit evidence can only
  be marked not applicable by hand.
- The organisation's own standards (e.g. national requirements): create and
  edit them requirement by requirement, or import a definition file; any
  standard can be exported in the same format and turned off.
- New report "Compliance with a standard" (PDF and Excel): overview by section,
  every requirement, gaps, what is assessed by hand, and every failed check of
  every asset.
- The benchmark policy's Benchmarks tab now counts each asset's latest audit of
  every benchmark (an asset audited as a Linux server and a Docker host counts
  in both).

### Benchmark policy

- New page Remediation & hardening → Benchmark policy: the organisation's
  decisions on the audit benchmarks. A rule names a benchmark and one check
  (shown with whether it fails in the latest audits now) or a whole level
  (e.g. L2), for every asset or one asset group, with a reason and an optional
  end date, and decides the check is **optional** (recommended, out of the
  compliance score and remediation, still in the risk score) or **excluded**
  (not applicable: out of the score, remediation and the risk score).
- Four eyes: a rule applies once someone other than the requester approves
  it. Managers and administrators decide; a whole level, or excluding a high or
  critical check, needs an administrator. Requests can be withdrawn, rules in
  force ended, and rules with an end date expire on their own. Every step is in
  the audit trail (`audit_policy.request/approve/reject/end`).
- Audits are scored under the rules in force: approving or ending a rule
  rescores that benchmark's audits at once, and new audits are scored by the
  `audit-policy` background task. The module's own score is kept
  (`audit_sessions.raw_compliance_pct`), and the Benchmarks tab compares the
  two. Remediation items for checks the policy no longer requires close with
  the reason "by policy".

### Unknown devices on the network

- New page Network & monitoring → Unknown devices: the addresses the monitored
  routers and switches see that are not in the inventory. NGCorion scans
  nothing; it reads their ARP table (IP ↔ MAC, IP-MIB, with the newer
  ipNetToPhysicalTable as fallback) and MAC table (which MAC behind which port,
  Q-BRIDGE-MIB, with BRIDGE-MIB as fallback) over SNMP, by default every
  15 minutes, with the SNMP credentials already given in NOC → Hosts.
- Each address shows the maker (from the MAC prefix, nmap's list), a guess of
  the kind with its icon (camera, IP phone, UPS, PLC, virtual machine,
  computer, network device …), the device, port and VLAN it was seen on (the
  access port when it shows on several), and when it was first and last seen.
  Random (private) MACs of phones and laptops are marked.
- Add as asset (IP, MAC and maker filled in, the asset type matching the guess
  chosen; counts against the license like any asset), or ignore one or many
  with a note. Tabs for new (24 hours), ignored, known, the devices read and
  their errors, and the settings (system administrators). The NOC dashboard
  shows the count.
- Alert "New device on the network" when an address that is not an asset first
  appears; what the first read of each device finds is the baseline and raises
  nothing, and more than 10 at once make one alert.
- Rows no longer seen are forgotten: private MACs after 7 days, unknown after
  30, known after 90, ignored after 365.

### Topology from LLDP and CDP

- NOC reads the LLDP (LLDP-MIB) and CDP (CISCO-CDP-MIB) neighbour tables of the
  monitored devices, by default every 60 minutes, and draws the Topology map
  from them: a cable reported from both ends makes one link, with the ports as
  the devices name them and the speed of the port. A link drawn by hand for the
  same ports is confirmed, never changed or doubled.
- Neighbours are matched with the inventory by the chassis id the neighbour
  reports, its MAC or management address, or its name. New view Topology →
  Neighbours (LLDP/CDP): on the map, not on the map, not in the inventory,
  removed from the map, the devices read, settings. A neighbour that is not an
  asset (access point, IP phone, server) can be added as one, its link drawn at
  once.
- A found link the devices stop reporting turns red and dashed and raises the
  new "Network link lost" alert; it is removed after 30 days. A found link
  removed from the map stays off it until "Add to map".
- The link panel shows where a link comes from and when it was last reported;
  the map counts found and missing links. Interface names on links can be up to
  100 characters.

### Unknown devices behind Cisco IOS switches, every VLAN

- A Cisco IOS switch keeps one MAC table per VLAN and only VLAN 1's answered
  before. NGCorion now reads the VLAN list (CISCO-VTP-MIB) and each VLAN's table
  (community@VLAN on SNMP v2c, context vlan-<id> on v3, up to 64 VLANs), so the
  devices of every VLAN are found with their switch port and VLAN.
- The Unknown devices search also matches the name of the device an address
  was seen on.

### Real ports on the Topology map

- A device polled by NOC is drawn with its own physical ports (IF-MIB, up to
  96) instead of the generic port list of its type, so a link drawn by hand or
  found over LLDP/CDP sits on the exact port; long and short port names
  (GigabitEthernet1/0/24, Gi1/0/24) are the same port.

### Persian sentences with English names

- In alerts, the audit trail, the asset page timeline and group runs, the
  device, port, user and product names inside a Persian sentence stay whole and
  in place (they used to be moved around by the right-to-left layout), a
  one-word name such as `dist-switch-02` no longer breaks at its hyphen, and a
  Persian sentence that starts with an English word (MAC, SNMP) reads right to
  left.

### Nine new device icons

- Camera, NVR, laptop, IP phone, UPS, PLC / industrial, WAF, IPS and VPN, with
  name and maker rules (e.g. Hikvision → camera, Yealink → IP phone, APC →
  UPS, Imperva → WAF). Icons chosen by hand stay; an asset whose icon is
  automatic may now show one of the new ones.

## 2.1.0 — 2026-10-17

### Licensing by number of assets

- A license covers a number of assets: the plan (Essential 25, Professional
  100, Business 250, Enterprise 500 / 1,000 / 2,500, Enterprise Unlimited)
  plus add-on packs of 50 assets. Audits and hardening runs are no longer
  counted; the audit/hardening quotas and the license server's `/consume`
  are gone.
- Every asset in the inventory counts. Adding an asset beyond the limit (by
  hand, by Excel import, from discovery) is refused with a clear message; an
  import or a bulk approval adds what fits and reports the rest.
- While the inventory is larger than the license covers, audits and hardening
  run only on the first assets the license covers (the oldest); the others
  stay in the inventory, marked "Outside license". Scheduled audits follow the
  same rule (before, they were not licensed at all), and so does the Cisco
  auto-audit.
- Without contact with the license server: the license's plan for 48 hours,
  then a pilot license (5 assets) for up to 30 days, then locked. The plan
  returns with the next answer from the license server; nothing changes on the
  license itself. Before, the license server overwrote the plan with the pilot
  plan for good. `LICENSE_OFFLINE_GRACE_HOURS` is no longer read.
- The License page shows the plan, assets used against the limit, add-on
  packs, expiry, the last contact with the license server, and the offline
  pilot; the asset pages show the same in the header. The heartbeat reports
  the asset count to the license server.
- Activating a license sends a heartbeat at once, so the license server sees
  the asset count from the moment of activation, not up to an hour later.

### Offline (air-gapped) licenses

- For a server without internet access: on the first-run screen or the
  License page, download a request file, have the license administrator sign
  it (license server admin console: the license must be marked offline), and
  upload the license file you get back. It is bound to this server and valid
  one year (never past the license's expiry); NGCorion then runs without any
  contact with the license server. Renewal is the same two-file exchange; the
  License page warns 30 days before the file ends.
- A file cannot be edited, forged or used on another server. A clock set back
  (before the file's issue time, or below the last time seen, also across a
  restart) invalidates the license.

### Licensing can no longer be bypassed by configuration

- Every answer of the license server is signed (Ed25519). NGCorion accepts an
  answer only if it verifies against a key built into the code, is about this
  license and this machine, and echoes the request's nonce. A stand-in server
  that answers "valid" no longer unlocks anything.
- The machine fingerprint is computed on the licensed machine (hardware/VM
  UUID and the host's machine-id). Before, it came from the license server
  itself, so every installation had the same fingerprint and one license could
  run on any number of servers.
- The offline cache stores the signed token and is verified again on restart;
  the 48h grace window counts from the signed issue time, and a clock set
  back invalidates the license.
- The license server's address is fixed: `https://lic.ngcorion.com`, part of
  the code next to its signing key, verified against the public certificate
  authorities. `LICENSE_SERVER_URL` and `LICENSE_SERVER_CA_BUNDLE` are no
  longer read (a leftover value only logs a warning).

### Release images carry the code

- The backend image contains all code and the built frontend; the checkout is
  no longer mounted into the container (`./app`, `front/dist`, `pyproject.toml`,
  `uv.lock`). Inside the image the code is root-owned and read-only for the
  application user. Development with live code: `docker-compose.dev.yml`.
- A `.dockerignore` keeps `.env`, TLS keys under `traefik/certs`, the git
  history, tests and local environments out of the image. Before, the whole
  checkout was copied in, including `.env`.
- Slow first starts: Postgres gets 5 minutes to create its database and
  the backend 10 minutes to apply every migration before their health checks
  count, and uvicorn waits 2 minutes for a starting worker (it killed every
  worker after 5 seconds on a slow VM, in a loop).
- The installation's `.env` (SECRET_KEY, SMTP, ...) is handed to the backend
  as environment variables (`env_file` in docker-compose.yml); the app used to
  find it only because it had been copied into the image.
- `deploy.sh` no longer needs Node.js on the host; it builds
  `ngcorion/backend:<version>` and keeps the previous image for rollback.
- Base images and the Python package index are build arguments
  (`BASE_REGISTRY`, `PYPI_INDEX`, `NPM_REGISTRY`); the defaults stay the
  Iranian mirrors. CI builds the image and checks it starts, answers and
  contains nothing it should not.

### Security (AFTA review)

- Idle sessions end: a session unused for `SESSION_IDLE_TIMEOUT_MINUTES` (30)
  is ended at the server and its token revoked; the UI signs out after the
  same time without keyboard or mouse input (its automatic refreshes would
  otherwise keep a session alive on an unattended screen). New table
  `user_sessions`.
- A notice on the login page before sign-in (`LOGIN_BANNER`, or the built-in
  Persian/English one).
- The audit trail (`audit_logs`) is append-only in the database too: a
  trigger refuses changes and deletions (the backup/restore engine, which
  replaces the whole database, is the one exception).
- The sign-in history (`login_logs`) can no longer be cleared from the Logs
  page: it is an authentication record, and clearing it also reset the
  failed-login counter an attacker is held back by.
- System Configuration → Pinned device keys (administrators): the SSH host
  keys and HTTPS certificates NGCorion pinned, with the asset each belongs to,
  and *Remove pin* for a device that was reinstalled. Before, a device that
  changed its key could not be audited again on the appliance (no shell to run
  `ssh-keygen -R`). Each removal is audited with the dropped fingerprint.
- Audit trail page (System → Audit trail, Logs read permission): the whole
  security audit trail (`audit_logs`) and every sign-in attempt
  (`login_logs`), with text search, filters (module, action, result, user,
  address, date range) and paging done on the server, and CSV export of what
  the filters select. Exports are formula-safe and recorded in the trail
  (`audit_trail.export`). Before, the Logs page showed only the latest 50
  entries of each section, with no search.
- A system administrator can set a temporary password for another user who
  cannot sign in and has no email for the self-service reset (User
  Management → key button; `POST /api/users/{id}/reset-password`). The
  password meets the password policy (the dialog can generate one), the
  user's open sessions end at once, the user must choose their own password
  at the next sign-in, and the action is in the audit trail
  (`user.password_reset`, never the password). Changing a password through
  Edit user still needs the user's current password (5f147c8); before, the
  only way back for such a user was to delete and recreate the account.
- Date fields follow the interface language: in Persian every date field
  (audit trail, reports, remediation deadlines and acceptances, asset dates,
  CVE export, NOC time range, the system clock) takes and shows Jalali dates
  with Persian digits, typed (`۱۴۰۵/۰۷/۱۹`) or picked from a month calendar
  that starts on Saturday. Before, they showed the browser's Gregorian
  `mm/dd/yyyy` picker. The calendar arithmetic is checked day by day against
  ICU for 1950-2060. The report builder's period labels read "From date" /
  "To date" (the Persian "To" was the word for an email recipient).
- The audit trail reads in Persian: the detail of every event and sign-in is
  translated at display time (the stored record and the CSV keep the original
  English). `scripts/audit_messages.py` finds every sentence the code writes
  into the trail, and a test fails when a new one has no translation. The Logs
  page says it shows the latest 50 entries of each section and links to the
  audit trail.
- The sign-in history table (`login_logs`) is now created by a migration. It
  was only ever made by `create_all` at application start, so a database
  built by Alembic alone (a restore into an empty database, tools, CI) had no
  sign-in history table. CI now checks after the migrations that every model
  table exists (`scripts/check_migrations_cover_models.py`).
- License activation and offline license installation, accepted or refused,
  are written to the audit trail (`license.activate`,
  `license.offline_install`) with who did it (or the first-run screen), the
  address, and the license key masked to its first and last four characters.
- `SECRET_KEY` must have at least 32 characters and must not be a placeholder
  published in the repository (`config.py`, `.env.example`); NGCorion stops at
  start-up otherwise. It signs every session token and protects the stored
  secrets, and a short key can be brute-forced offline from one token.
- Password-reset codes are never written to the log. Without a mail server
  in `.env` (the appliance's default) the code used to be logged in clear
  instead of sent, so anyone able to read the log could reset any account.
  Reset emails now go through the mail server of System Configuration > SMTP
  (the one alerts and reports use), with the `.env` SMTP settings as a
  fallback; without either, nothing is sent and the log says so.

### Virtual appliance

- `appliance/build.sh` builds NGCorion as a virtual appliance: an OVA for
  VMware (EFI, Secure Boot, pvscsi, vmxnet3, deploy-time settings in
  vCenter), a VHDX for Hyper-V and a qcow2 for KVM/Proxmox. Ubuntu 24.04 LTS
  with Docker and every container image preloaded; no internet access needed.
- First start on the console: host name, network, NTP and the web
  administrator's password; the connection to lic.ngcorion.com is checked. Each appliance makes its
  own secrets, database password, certificate and machine-id. The same
  values can come from vCenter's OVF properties for an unattended start.
- Afterwards the console shows a menu (status, network, host name, NTP,
  license server connection check, restart, log, admin password reset,
  reboot, shut down).
  No shell, no SSH, no login prompt on any terminal, root locked, GRUB
  entries cannot be edited.
- Built on GitHub too (`.github/workflows/appliance.yml`): a version tag
  (`v2.1.0`) or a manual run builds the OVA, VHDX and qcow2 on GitHub's
  servers (KVM) and attaches them to a draft release, with SHA256SUMS.
  Images over GitHub's 2 GiB per-file limit come in parts; the release notes
  give the commands to join them.

### Compiled backend

- The production image runs the `app` package compiled to native modules
  (Cython 3.2), stripped of symbols; the `.py` sources are not in the image.
  Licensing, permissions, quotas and every feature module can no longer be
  read or edited in place on an installation. Three schema-only modules
  stay source (a Pydantic limitation); the build refuses to leave any
  licensing module uncompiled. Tests and development use the source; CI
  checks the image contains no other source and starts it.

### Documentation (AFTA)

- Persian user guide (`docs/fa/USER_GUIDE.md`, AGD_OPE), administrator guide
  covering delivery, installation, secure configuration and operation
  (`docs/fa/ADMIN_GUIDE.md`, AGD_PRE/AGD_OPE) and security architecture
  (`docs/fa/ARCHITECTURE.md`, ADV_ARC); the Security Target points to them.

### Asset icons
- New printer icon (printers, MFPs, copiers, plotters; by name, or by maker:
  Kyocera, Ricoh, Xerox, Konica, Lexmark, Brother), with the maker under it.
  The default "Printer" asset type uses it without any change. The desktop
  icon is now called "PC / workstation" so it is found as a PC.

### Fixes
- The audit trail's date range counts whole days in the time zone set in
  System Configuration, as reports do; before, a day ran from 03:30 to 03:30
  in Tehran (UTC days), so events after midnight landed on the wrong day.
- The asset overview (`/assets`) asks for an asset permission and the License
  page for a system administrator, as the menu already did: a direct URL now
  says "no access" instead of a half-empty page. The asset-limit dialog offers
  the License page to administrators only.
- The asset list no longer fails for everyone once the user who owned an
  asset is deleted (the owner becomes empty, which the API refused).
- Narrow screens: on a phone-sized screen (640 px or less) the menu starts as
  the icon rail, so pages keep their width; the audit trail's buttons wrap
  instead of running off the screen. A closed menu group's arrow points along
  the line (right in English, left in Persian). Checked in English and Persian
  at 1440, 1024, 768 and 390 px.
- The PDF guides print every nested list as a list: sub-items written with
  three spaces came out as a literal `*` (installation, Docker setup, audit
  credentials) or flat (audit trail review); the review section names the
  page's three tabs.
- `deploy.sh` starts the backend with `--remove-orphans`, so an upgrade from
  2.0.0 also stops the `redis` container the release no longer has.

Checked with an upgrade from 2.0.0 on real data: 2.0.0 database (users,
permissions, assets, sign-ins, audit events) migrated to this release, schema
identical to a fresh install, sign-in, audit trail and temporary passwords
working; a 2.0.0 backup restored into this release the same way, with the
audit trail still append-only.

### Asset groups, bulk edit and group audits

- Tags on assets ("pci", "web"), added or removed for many assets at once.
- Asset groups (Assets → Asset groups): dynamic, by conditions that all have
  to hold (type, Risk zone, owner, location, status, operating system,
  manufacturer, name, tag, IP range in CIDR), re-evaluated every time the
  group is used; or static, assets chosen by hand. The editor shows the
  assets that match while the conditions are written.
- Bulk edit in the asset list: add or remove tags, set owner, location,
  status or Risk zone, add to a static group, delete. Each changed asset gets
  its own change-history entry; deleting asks for the number of assets to be
  typed.
- Credential profiles (System Configuration, system administrators only):
  SSH, WinRM, SQL Server or Sophos API sign-in details defined once,
  encrypted under their own key and re-keyed on restore to another server.
  Write-only: a password is never shown again, an empty field keeps it. Each
  profile can be tried on one asset (a sign-in only), carries a password
  change period (default 90 days, alert "Credential profile due for a password
  change"), and shows when it was last used. Using a profile needs the new
  "Use credential profiles" permission.
- Group audits (Security assessment → Group audits): every asset of a group,
  one technology, one credential profile, up to 50 at a time. Each asset gets
  its normal audit session and score; the run lists what failed and why
  (sign-in refused, unreachable, not covered by the license, no address,
  interrupted by a restart, error) and retries only those. A restart marks
  audits that were running as interrupted and carries on with the queue.
  Stopping cancels what has not started. Alert "Group audit finished with
  failures".
- Scheduled audits can target a group with a credential profile instead of
  one asset with typed credentials; no credentials are stored in the
  schedule. A group or profile used by a schedule cannot be deleted.
- Every group, profile, bulk change and group audit is in the audit trail
  (who, what, which profile), without any secret.

### One page per asset

- Clicking an asset's name in the inventory opens its page
  (/assets/inventory/<id>): type, status, address, tags, groups (static or by
  rule), license coverage; risk score, latest compliance, vulnerabilities,
  open and overdue remediation, last configuration backup and changes outside
  NGCorion, SNMP and syslog; open alerts; latest audit of each technology,
  top vulnerabilities, remediation items, backups with "What changed",
  details, monitoring, topology neighbours, software and hardening; and a
  timeline across all modules.
- Each section shows only when the user may read its module; audits and
  hardening follow the same "own items only" rule as their own pages
  (GET /api/assets/{id}/360).
- Persian: a middle dot next to a number read as a Persian zero ("۲۴ ·"
  looked like "۲۴۰"); Persian now separates with "،", and a test keeps it so.
  Backup coverage by device type uses Persian digits.

### Device health over SNMP

- Every NOC poll also reads CPU, memory, disk and temperature: HOST-RESOURCES-MIB
  (Linux, Windows), net-snmp's UCD-SNMP-MIB, ENTITY-SENSOR-MIB, and the Cisco
  (CPU, memory pools, environment) and FortiGate MIBs. The host page has a
  "Device health" card (the four values, the file systems, the temperature
  sensors, the device's own uptime — hrSystemUptime, not the SNMP agent's),
  charts of each value in History (6 hours by default), and the restarts NOC
  noticed. The host list has CPU, memory and disk columns; the asset page shows
  them too.
- A restart is noticed when the uptime starts again from zero (the 497-day
  counter wrap is not one) and raises the alert "Device restarted".
- New alerts: "CPU usage high" and "Memory usage high" (every poll of the window
  at or above the threshold, 90% for 10 / 15 minutes by default — a short spike
  does not count), "Disk almost full" (90%) and "Temperature high" (70 °C,
  critical).
- Fixes: on the host page in Persian the interface filters compared translated
  labels with English groups, so the interface table could show nothing;
  interface status and counts are now translated and use Persian digits. The
  host page fits a phone screen.

### Syslog from the assets

- NGCorion receives syslog on UDP and TCP port 514 (Network & monitoring ->
  Syslog). Off until a system administrator turns it on; on, off, UDP/TCP,
  retention (30 days by default), a disk budget (5 GB, the oldest go first)
  and which levels are kept take effect within 15 seconds, without a restart,
  and are in the audit trail.
- Only addresses of assets in the inventory are kept; messages from other
  addresses are dropped and those addresses listed, so the device can be
  added. Per-address rate limit, message size limit, TCP connection limits.
- RFC 5424, BSD/RFC 3164 (Linux, Cisco IOS with sequence numbers and
  origin-id, Cisco NX-OS with the year first, a relay's header in front of
  the device's own) and FortiGate key=value logs are parsed into time, host,
  program or event name, severity and text; TCP takes one message per line or
  octet counting.
- The page: messages with asset, severity, period and text filters, live
  refresh, older pages, CSV export; which assets send and when they last did;
  the addresses outside the inventory; how to set up Cisco IOS, FortiGate and
  rsyslog.
- Alerts: "Severe syslog message" (critical or worse by default), "Asset
  stopped sending syslog" (24 hours), "Syslog from an address outside the
  inventory" (off by default), "Syslog intake not listening".
- docker-compose publishes the host's port 514 (UDP/TCP) to the container's
  5514 (the app does not run as root); SYSLOG_BIND_ADDR limits it to one
  interface. Syslog messages are part of the optional "NOC monitoring
  history" in NGCorion backups.

### Scheduled configuration backups and change detection

- Backup schedules (Device backups → Backup schedules): back up every device
  of an asset group (Cisco IOS, FortiGate, Linux, Apache, MongoDB) with an
  SSH credential profile, nightly at 02:00 by default, up to 50 devices at a
  time. Each run lists every device's result (first backup, unchanged,
  changed with lines added and removed) and why a device failed (sign-in
  refused, unreachable, no address); failed devices can be retried. No
  credentials are stored in the schedule.
- An unchanged configuration is not stored again; the latest backup records
  that the device was still the same ("still the same on …").
- Every backup — by hand, before a hardening or a restore, scheduled — is
  compared with the device's previous one. Cisco IOS and FortiOS are compared
  as configuration trees, so timestamps and counters that differ between two
  captures are not a change; Linux, Apache and MongoDB file bundles are
  compared file by file.
- A change is "by NGCorion" when a hardening or a restore ran on the device
  between the two backups, otherwise "outside NGCorion". New alerts
  "Configuration changed outside NGCorion" (warning, on by default),
  "Configuration changed by NGCorion" (information, off by default) and
  "Group backup finished with failures"; each links to the comparison.
- Compare any two backups of a device ("What changed", or pick two and
  "Compare selected"); the backup list shows the change badge, the number of
  scheduled backups and of changes, and filters for changes and source.
- Retention: backups identical to the previous one are removed after 90 days
  (configurable, 7–3,650); every changed version, the latest and first backup
  of each device, and backups a hardening or restore relies on are kept.
- Backup on a reported change: when a device sends syslog to NGCorion, the
  configuration change it reports (Cisco IOS/IOS-XE `%SYS-5-CONFIG_I`, NX-OS
  `%VSHD-5-VSHD_SYSLOG_CONFIG_I`, FortiGate "Object attribute configured" /
  "Configuration changed") is recorded with who made it and from which
  address. About a minute after the last change the device alone is backed up
  with the credential profile of the enabled backup schedule that covers it,
  and compared as usual; at most once every 5 minutes per device. The backup
  (source "On reported change"), the comparison, the "Configuration changed
  outside NGCorion" alert and the asset's timeline say who changed it and from
  where. Without a covering schedule the new alert "Configuration change
  reported, no backup taken" is raised. On by default; Syslog → Settings
  turns it off.
- Fixes: scheduled group audits are labelled "Group audit (…)" in the
  schedule list; schedule times, next run and history use Persian digits and
  dates, and the run status is translated.

### Sign-in with Active Directory / LDAP
- Users sign in with their organization account. Active Directory, or another
  LDAP directory (OpenLDAP, FreeIPA); several servers tried in order; LDAPS or
  StartTLS, the server certificate checked against the uploaded CA (or the
  system's) and the server name; or, chosen explicitly for directories without
  a certificate, plain LDAP on 389 (passwords cross the network unencrypted:
  the settings show a warning and choosing it is in the audit trail; a DC that
  requires LDAP signing refuses it with a clear message). The service account's password is stored
  encrypted and never sent back to the browser.
- Directory groups map to a role and, below system administrator, module
  permissions; a user gets the highest role and every permission of their
  mapped groups, nested groups included. A user in no mapped group, or
  disabled in the directory, cannot sign in (and sees only "incorrect username
  or password"; the reason is in the audit trail).
- The account is made at the first sign-in; its role and permissions follow
  the directory at every sign-in and every 15 minutes, when accounts disabled,
  deleted or out of every mapped group in the directory are turned off.
  Turning directory sign-in off ends every directory session at once.
- Local accounts always sign in with their own password, so a local
  administrator still gets in when the directory is down; that raises the new
  "Local administrator signed in" alert. New alert: "Directory not reachable".
- Directory accounts have no password change or reset in NGCorion, and their
  name, role and permissions cannot be edited there (User Management marks
  them "AD"). Two-step sign-in applies to them by role, its password step
  checked against the directory.
- Settings: System Configuration → Active Directory / LDAP, with connection
  test, group search, a test of one user (groups and resulting role), and the
  last account check. Tested against Samba AD (LDAPS, StartTLS, nested groups,
  disabled accounts, failover) and OpenLDAP. New dependency: ldap3. Migration
  `e5a7c9b1d3f8`.

### Two-step sign-in (FIA_UAU.5)
- After the password, a 6-digit code from an authenticator app (TOTP, RFC
  6238: Google Authenticator, Microsoft Authenticator, FreeOTP...), or a
  one-time recovery code. Works offline; no SMS or email. A code is accepted
  once, 30 s either side of now. The password step alone returns only a
  five-minute token that opens nothing but the code step; wrong codes count
  towards the sign-in lockout.
- Setup from the account menu: password, QR code (or the key by hand), first
  code, then 8 recovery codes shown once (copy or save). Moving to a new phone
  needs a code from the old one; new recovery codes and turning it off need
  the password and a code.
- Policy (System Configuration → Two-step sign-in, system administrators):
  the roles that must use it (default: admin and manager) and the days such a
  user has to set it up from their next sign-in (default 7; system
  administrators none). After that, the session reaches only the setup.
- Turning it on or off, moving it, or a reset ends the user's other sessions.
  A system administrator resets it for a user who lost the phone and the codes
  (User Management, which also shows everyone's state); the VM console's
  "reset the web administrator's password" resets it for `admin` too.
- The secret is encrypted under its own key (and re-encrypted when a backup
  is restored on another server); recovery codes are kept only as salted
  PBKDF2 hashes. Every step is in the audit trail.
- Upgrade note: system administrators set it up at their first sign-in after
  the upgrade (migration `d4f6a8c0e2b6`).

### Audit storage (FAU_STG.3 / FAU_STG.4)
- When free disk falls below `STORAGE_CRITICAL_MB` (500 MB by default),
  changes are refused (507) to everyone but system administrators, and
  scheduled audits, discovery, reports and backups wait; reading and signing
  out go on. Entering and leaving this state is recorded in the audit trail
  and shown in the health check (`storage_guard`), which also gives the size
  of the database, the audit trail and the sign-in history. The "Disk space
  low" alert (2 GB) warns well before.
- New archive tool, `python -m app.modules.audit_archive export | verify |
  purge`: writes the audit events and sign-ins older than a day to a zip with
  a SHA-256 manifest, and removes from the database only rows that are byte
  for byte in a verified archive, recording the removal (count, cut-off,
  archive hash) in the trail. Tested at 300,000 events: 5 s to archive (4 MB),
  7 s to remove.
- Fix: `python -m app.modules.sysbackup.cli` (backup and restore from the
  command line) failed in the production image, whose modules are compiled
  and have no code object for `python -m`. Command-line entry points now stay
  Python source (`RUN_AS_MAIN` in `scripts/compile_app.py`); a test checks
  every `python -m` the documentation gives.

### Performance
- The audit trail's search box uses a trigram index (PostgreSQL's pg_trgm, in
  its own schema `ngcorion_ext`): at a million events a search takes 13-200 ms
  instead of 1.4-1.9 s, and a filtered CSV export 50 ms instead of 0.8 s.
  Building the index on an existing million-event trail takes about 35 s
  during the upgrade. Where pg_trgm cannot be created the migration skips the
  index with a warning and search works as before.

Load-tested at 2,500 assets, a million audit events and 200,000 sign-ins:
asset list (all 2,500) 220 ms, every audit trail and sign-in history page,
filter and facet under 250 ms.

### A clearer menu
- The sidebar follows the work: Assets, Security assessment (risk, audits,
  CVE), Remediation & hardening, Device backups, Network & monitoring,
  Reports, Administration; at most seven entries per group, plain names
  instead of the two "Operation & Device" entries.
- Group headings open and close their group (the current page's group stays
  open, the rest is remembered per browser); the overview pages that used to
  open only from a clickable heading are entries of their own. Collapsed, each
  group is an icon whose entries appear beside it. Entries are real links.
- Every entry needs the permission its page needs: Risk and License were shown
  to everyone, and a user without the risk permission landed on "no access".
  The license and NGCorion backup entries are for system administrators.
- Logs and the audit trail are one page, "Logs and audit trail", with the
  module activity as its third tab; `/settings/logs` opens that tab. The CVE
  database moved to Administration. Page URLs are unchanged.

### Documents as PDF
- The Persian user guide, admin guide, security architecture and Security
  Target are printed to PDF by `scripts/docs_pdf.py`: right-to-left A4 in the
  Vazirmatn font, a cover (product, version, document id, Jalali date), a
  linked table of contents, bookmarks and page numbers; links between the
  documents lead to the other PDFs. CI builds them on every push (artifact
  `ngcorion-docs-fa-pdf`) and the appliance release attaches them, listed in
  `SHA256SUMS`. The Markdown stays the source.

### Smaller deployment

- The Redis container is gone from `docker-compose.yml` and the appliance: no
  NGCorion code used it (the license server, which did, has its own). One
  service, image and volume fewer to run, patch and secure.

### Code standards

- The backend is linted in CI with ruff (pyflakes and syntax errors: unused or
  duplicate imports and variables, undefined names; rules in `pyproject.toml`).
  About 200 unused imports, dead variables and duplicate imports were removed;
  behaviour is unchanged.

### Dependencies

- React 19, Vite 8, ESLint 10; FastAPI 0.142, Alembic 1.20, Netmiko 4.8,
  cryptography 50.0.2.

### Upgrade notes

- Docker installations: start with `docker compose up -d --remove-orphans` so
  the old `redis` container is removed; the `redis_data` volume can then be
  deleted (`docker volume ls`, `docker volume rm <project>_redis_data`). The
  appliance does this by itself.
- Docker installations: check that `SECRET_KEY` in `.env` has at least 32
  characters (the appliance generates 64). A shorter key now stops the start.
  Replacing it signs everyone out and makes stored secrets (scheduled-job
  credentials, SNMP, SMTP, backup destinations) unreadable: re-enter them, or
  restore a system backup, which re-encrypts them under the new key.
- Images built before this release contain the `.env` of the checkout they
  were built from, if it had one. After upgrading, delete the old backend
  image (Compose named it after the folder, e.g. `ngcorion-backend`; see
  `docker images`), and rotate those secrets if such an image ever left the host.
- Requires the matching license server release (signed answers, migration
  005). Upgrade the license server first; older NGCorion releases keep working
  against it.
- This release trusts the license server key `02f8c805e424e285`
  (lic.ngcorion.com, `app/core/license_keys.py`); the license server must sign
  with the matching private key (`GET /api/signing-key` shows its key id).
- System administrators (role `admin`) set up two-step sign-in at their first
  sign-in after the upgrade: until then the session opens only the setup.
  Managers get 7 days. Have an authenticator app ready; the policy is in System
  Configuration → Two-step sign-in.
- docker-compose now mounts the host's `/etc/machine-id`. On the first
  validation after the upgrade each installation re-activates once, binding
  its license to the real machine; a second copy of the same installation is
  then refused. To move a license to new hardware later, use "Release
  machine" in the license admin UI.

### Upgrade test

- 2.0.0 (`7f5be33`) to 2.1.0 on a database created and filled by 2.0.0 (40
  assets, two users, 25 sign-ins, 15 audit events): every migration ran
  (`f9c2d4e6a8b0` → `d1f3a5c7e9b2`); the upgraded schema equals a fresh
  install's column for column and index for index; the 2.0.0 password still
  signs in, the admin is taken to the two-step setup first, and all main pages
  then open without a server or page error; the 2.0.0 assets, audit events
  and sign-in history are there, and the 2.0.0 user's permissions still apply.
- Full test suite on a freshly migrated database: 3,366 passed, 60 skipped.

## 2.0.0 — 2026-10-04

### New audit and hardening targets

All on the shared benchmark engine (`app/modules/benchmark`), with typed
hardening parameters, verified fixes and Harden All:

- Active Directory (CIS domain-controller profile plus domain checks beyond CIS)
- Windows DNS Server (DISA STIG) and Windows DHCP Server (Microsoft guidance)
- IIS 10 (CIS)
- Docker (CIS Docker) and Kubernetes (CIS Kubernetes, kubeadm)
- MySQL 8 (CIS)
- VMware ESXi 7/8 (CIS)
- NGINX (CIS NGINX)
- Sophos Firewall (vendor hardening guide, XML API)

### New modules

- CVE database with online and signed offline updates (NVD, CISA KEV, EPSS)
- Distribution security advisories (Ubuntu, Debian, RHEL family via OSV)
- Software inventory per asset, with change history and CVE matching on real versions
- Remediation tracking with deadlines and risk acceptance (four-eyes approval)
- Reports: catalog of 14 reports, PDF and Excel, archive, schedules and e-mail
- Alerts and notifications (e-mail, SMS, syslog, webhooks)
- NGCorion self-backup: encrypted backups, remote destinations, verified restore
- Configuration restore from device backups with automatic revert
- Bilingual interface (Persian, right-to-left with Solar Hijri dates, and English)
- Target picker driven by the target catalog; an icon for every asset type

### Security

- Server-side logout: access tokens carry an id and are revoked on logout.
- Passwords chosen by someone else (new accounts, the first administrator)
  must be changed at first login; users can change their own password.
  `scripts/init_db.py` no longer creates a default password.
- Every audit session listing, count, history and statistic is limited to the
  caller's own sessions for non-admins, as the detail endpoints already were.
  Hardening requests must own the session, finding or action they name.
- Hardening parameters: numbers are substituted in canonical form.
- PDF reports load only the bundled fonts; Excel exports never store a formula.
- Discovery port lists, Sophos API entity names and OSV URLs are validated
  or encoded before use.
- python-jose replaced by PyJWT; CI checks dependencies for known
  vulnerabilities (pip-audit, npm audit) and Dependabot proposes updates.
- The backend container runs as an unprivileged user.

### Fixes

- Background tasks run once across uvicorn workers (leader election).
- Health checks count only this database's advisory locks.
- The hardening audit log now records the asset and session of a preview
  (it read a relationship that does not exist).
- Discovery records the MAC vendor of hosts.

### For developers

- `README.md`, `docs/ARCHITECTURE.md` and `docs/DEVELOPER_GUIDE.md` describe
  the system, its security rules and how to extend it.
- Every backend module, public class and function has a docstring; every
  frontend file starts with a comment saying what it is for.
- CI runs the backend tests on PostgreSQL, the frontend lint (no warnings),
  tests, translation check and build.

### Upgrade notes

- Apply the migrations (`alembic upgrade head`; the container does this on
  start). New tables include `revoked_tokens`; `users` gains
  `must_change_password`.
- Existing users are not forced to change their password. Accounts created
  from now on are.
- Non-admin users now see only their own audit sessions in every list.
