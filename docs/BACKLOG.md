# Backlog

What is left to do, in the agreed order, and what is known to be incomplete. Updated in the same
commit as the work it describes: an item moves to "Done" with its commit, a new limit or bug found
in testing is added here before it is fixed or deferred. Persian guides describe what is shipped;
this file describes what is not (yet).

## Now: improvements before phase D

| # | Improvement | State |
|---|---|---|
| I1 | Latin names (devices, ports, users, products) inside Persian sentences from the server (alerts, audit trail) kept whole and in place: first-strong isolation in `tb()` | done (3ac5ec3) |
| I2 | Topology nodes draw the device's real interfaces (from the NOC poll) instead of the generic port catalog, so a link found over LLDP/CDP sits exactly on its port | done (f0f10f8) |
| I3 | Cisco IOS MAC tables of every VLAN: read the VLAN list (CISCO-VTP-MIB) and each VLAN's BRIDGE-MIB table (`community@VLAN` on v2c, context `vlan-<id>` on v3) | done (6ed4f95) |
| I4 | From testing: the Iran time zone was hard to find (a bare list of 418 IANA names, nothing selected); no sms.ir provider; no policy for what goes out by email and SMS, and the reset code by email only | done (eaec020) |
| I5 | Recommended action for every CVE finding (Linux, Windows, devices, other software) and an upgrade plan per asset | done (d3d5f54) |
| I6 | From testing: the benchmark policy offered only Linux (the benchmarks audits had run); all 17 families, from the rule catalogs | done (9c4a9ce) |
| I7 | From testing: an administrator could not change their own email or phone (the form sent the unchanged role and permissions) | done (6def5d7) |
| I8 | From testing: SAN and storage in the Cisco SAFE checks, a Data Center with SAN design template; external networks (Internet, MPLS, WAN, SD-WAN, LTE, public cloud, partner) on the topology and in designs, read by the checks, with a Branch with WAN template | done (27f7a7e) |
| I9 | From testing: the OVA was refused by ESXi older than 6.7 ("Unsupported hardware family 'vmx-14'"); hardware version 13 (ESXi 6.5 and later) | done (cb8dcdd) |
| I10 | From testing: an audit result's conformity and non-conformity were wrong (not over the scored checks, not the session's score) | done (59b2867) |
| I11 | From testing: on the appliance the admin password chosen at setup or reset at the console never signed in (no admin account was made) | done (8b73e39) |
| I12 | From testing: an offline license file installed on the appliance did not hold; after a reload the activation screen came back (only one of the four worker processes had it) | done (147bb27) |
| I13 | From testing: online licensing failed (lic.ngcorion.com sends an incomplete Let's Encrypt Gen Y chain, not changeable); the license server's certificate is not checked (product decision), the signed answers are | done (2.3.0) |
| I14 | From testing: the appliance disk does not grow when the virtual disk is enlarged | done (2.3.0) |
| I15 | From testing: SSH to the appliance, limited to the console menu | done (2.3.0) |
| I16 | Updates for the appliance: a signed update package, from the release repository on git.ngcorion.com (Gitea) or uploaded offline | done (2.4.0) |
| I17 | Outbound proxy set in the web interface (CVE/EOL feeds, license server, software updates); releases ship only the OVA | done (2.5.0) |
| I18 | Full review before 2.5.0: OWASP WSTG, secure coding, pentest, every menu, annotations and tags | done (2.5.0; docs/SECURITY_REMEDIATION_CHECKLIST.md phase 5) |
| I19 | Topology: the network as discovered over LLDP/CDP next to the drawn map, the differences with one-button fixes, location boxes, auto-arrange, export (SVG, PNG, draw.io) | done (2.5.0) |
| I20 | From testing 2.5.0: discovery of a single IP found no open port and a Windows Server WinRM audit could not connect. Cause: the targets were in 172.16-31, where Docker inside the appliance had docker0 (172.17/16) and NGCorion's network (172.18/16). Docker moves to 100.127.248.0/21 (console item to change it); discovery and WinRM name such an address; a refused WinRM password is no longer tried three times (account lockout) | done (2.5.1) |
| I21 | From testing: NOC hosts kept dropping to unreachable and only "Poll Now" brought them back. Cause: one SNMP request, no retry, 3-second timeout over UDP; a failed sweep write left the shared session in pending-rollback state and silently lost every host after it; the sweep loop could die while the leader kept its lock and health still said "running". Fixed: retries and a configurable timeout (`NOC_SNMP_RETRIES`, `NOC_SNMP_TIMEOUT_SECONDS`), per-host rollback, an unkillable loop with a supervisor, a health check of the sweep's progress, and "Poll All Now" running in the background (guarded by a sweep lock, followed by `GET /api/noc/poll-all/status`) instead of holding the HTTP request open | done |
| I22 | VMware inventory sync (phase 1): connections to any number of vCenters and standalone ESXi hosts (one collector, both speak the same SOAP API), read-only, paginated at 1000 objects; virtual machines matched to assets by BIOS uuid first, then MAC, address and name; a new machine waits in an approval queue (bulk approve; a refusal - no host, license full - is reported, not raised); the license's asset limit is counted before a sync writes anything and an over-limit sync stops having changed nothing; ESXi hosts resolved to their asset or created on request; a background sync on each connection's own interval under a singleton lock; certificate trust-on-first-use with an explicit "accept the new certificate". Phase 2: the folder path, datacenter and cluster of each machine are read from the folder tree once per sync, shown in the queue and filterable (a folder filter includes its subfolders; the dropdowns offer only what is in the queue). Not yet: tag-based filtering - pyVmomi carries no types for the vSphere tagging service, so it would mean the REST API and a second authentication path, which the design deliberately avoids; IPAM | done (2.6.0) |
| I23 | Inventory agent: one-time enrolment tokens, an Ed25519 key per agent and a signature on every request (no dependency on where TLS ends, so no new port and no Traefik change), reports of addresses, listening ports and resources, matching to an asset by product uuid then MAC, address and hostname, agent-sourced ports kept apart from scanned ones, and the license counted before an unknown machine is added. The Go binary is in `agent/` (Linux and Windows, standard library only), built once by `scripts/build_agent.sh` and shipped two ways: inside the appliance, handed out by `GET /api/agent/download/{platform}` so an offline site needs nothing but its NGCorion host, and attached to each GitHub release. Not yet: installed software and command pull-down | in progress |
| I24 | The address register (IPAM), as a record rather than an allocator: networks (any number, nested, one CIDR each, with VLAN, site, gateway and an optional DHCP pool), addresses attributed to the most specific network, and three findings computed from data the product already has - one address on two assets, an address no network covers, two networks that overlap. The four counts (in the inventory, reserved, in the DHCP pool, not in the inventory) are shown separately because an address inside a DHCP pool is unknown, not free. NGCorion never hands out an address; the page says "not in the inventory", never "free". Deliberately not done: allocation, DHCP server integration | done (2.6.0) |
| I25 | Hardening has no rollback: a backup is taken before a change but never used to undo it, and a backup is useless when the change itself cuts the access needed to restore it. No hardening family arms a device-side revert timer, verification runs on the same session that applied the change, and the backup checkbox is off by default. Found in testing 2.6.0. Plan: every hardening run inside a dead-man switch (arm, apply unsaved, reconnect, verify, then confirm or revert), a `hardening_runs` row like `backup_restores`, the backup made mandatory, and Cisco's `save_config` moved after verification. Design: `docs/fa/ROLLBACK_PLAN.md`. Phase 1 (Cisco, FortiGate, Linux/Apache/MongoDB) is in place on every hardening path — single check, selected batch and Harden All — with a `hardening_runs` record and `/api/hardening/runs`. Phase 2 done: Windows Server (the `secedit` export is kept on the host and a detached process restores it, which is what makes the text backup restorable at all) and nginx (the host timer over `/etc/nginx`, validated with `nginx -t` before reload). IIS is deliberately **blocked** rather than guarded: its changes are `appcmd` and registry settings that the policy snapshot does not cover. Phase 3: SQL Server takes a replayable `sp_configure` snapshot before the run and replays it on failure (no timer of its own, said plainly); FortiGate's manual fixes are inside the guard too; and the default is now "refused unless guarded", so ESXi, IIS, Active Directory, DHCP, DNS, Docker, Kubernetes, MySQL and Sophos do not run without an explicit acknowledgement. Left: real guard for IIS (`appcmd list config /xml`) and for the remaining families, if a customer needs them | done (2.7.0) |

## 2.9 — benchmark coverage (agreed 2026-12-03)

The product is sold as a CIS audit and hardening platform, so a customer running a
platform it does not cover finds nothing to audit and concludes the product is
incomplete. The gaps below were measured from the code on 2.8.0, not estimated.

| # | Gap | State |
|---|---|---|
| C1 | Windows Server 2019 was missing from the target picker, and 2016/2022 were the 2025 rule set relabelled (the builders said "CIS data pending"); a 2019 build was mapped to the 2022 gate | done — 2019 has its own gate and rule set; every version emits `WIN-<year>-*` ids; per-version deltas drop a control the version cannot set; 2012 and 2012 R2 have their own gate and label (the controls they share with 2016, stated as such); a build no benchmark covers (2008 R2) is scored against the newest set and the session records which benchmark it actually used (`audit_sessions.benchmark_version`) |
| C2 | The benchmark a session was scored against was never recorded | done — `benchmark_version` on the session, set by every family (Windows per version, FortiGate names the host's FortiOS, Linux per distro profile, SQL Server per version, Apache/MongoDB their fixed benchmark), returned by `/api/audit/sessions/{id}` |
| C3 | FortiGate: the benchmark carried no version number, and the rules are written against FortiOS 7.0.x; 7.2/7.4/7.6 were audited with no indication | done (label names the 7.0.x rules and the host's own version). Remaining: a 7.4/7.6-specific control delta |
| C4 | Kubernetes rules follow the CIS Kubernetes Benchmark v1.9 layout (kubeadm); later editions (1.10+) and their changed checks are not applied, and the edition is not recorded on the session | done — the session names the edition and the node's own release, and the later-edition `--service-account-extend-token-expiration` check is added; a full 1.10+ rule diff remains a follow-up when the edition's PDF is available |
| C5 | Windows hardening: measured on 2.9, 203 of 273 checks are auto-fixable and every remaining check has an explicit manual entry (no check is left undefined). User Rights Assignment (2.2.x) is deliberately manual - rewriting the local security policy's privilege lists from code can lock an administrator out; a guarded secedit fix is the future option | done (auto-fixable + explicit manual; URA automation deferred on purpose) |
| C6 | Debian, SUSE, AlmaLinux, Kylin and UOS fall back to the generic Linux rules | done — `detect_distro` resolves Debian, AlmaLinux, SUSE/openSUSE, Kylin and UOS to their own profile and the hardening service maps them; an unknown family still reports the shared rules and names the profile |
| C7 | Docker, nginx, IIS, ESXi, MySQL, MongoDB and Kubernetes carried no benchmark version number | done (each spec names its edition; Sophos and DNS/DHCP follow vendor guidance, not a numbered CIS benchmark) |
| C8 | Platforms with no audit at all: Oracle Database, PostgreSQL, Redis, MariaDB, NX-OS, IOS-XR, Juniper, Palo Alto, F5, Check Point, Huawei, H3C, MikroTik, vCenter, Exchange Server, Windows Server 2012/2012 R2 | done — PostgreSQL, Redis, MariaDB, Oracle Database, Windows Server 2012/2012 R2, Cisco NX-OS and IOS XR, Juniper Junos, Palo Alto PAN-OS, F5 BIG-IP, Check Point Gaia, Huawei VRP, H3C Comware, MikroTik RouterOS, Exchange Server and VMware vCenter |
| C9 | Organisations cannot add their own benchmark (national requirements) | done — `custom_benchmarks` + `custom_benchmark_checks`, regex-over-section checks scored next to the standard ones, CRUD API and page; audit-only (no automatic fix) |

Bugs reported from testing on the customer test server go before everything else here.

Benchmark editions: a module declares the releases it supports (`ModuleSpec.editions`,
`app/modules/benchmark/versions.py`), the engine resolves the host's edition, applies its
delta and records its label. MySQL, MariaDB, PostgreSQL, Redis, Oracle and ESXi declare
editions now; the remaining families and the per-edition control deltas still need the
edition's own document to be checked against, so they carry one label and no delta.

Follow-up measured after the 2.9 pass: the controls each family carries are now the
benchmark's own set as far as the collector can prove it, and
`tests/test_benchmark_coverage.py` refuses a module that arrives with a rule it cannot
collect, a duplicate id or a check with no hardening state. What remains is depth the
current collectors cannot reach — per-role checks that need a live database session
(Oracle `AUDIT` policies, SQL Server surface area), and the platform-specific deltas
that need the edition's PDF (FortiOS 7.4/7.6, Kubernetes 1.30+).

Measured now (`python3 -I scripts/benchmark_coverage.py`, full table in
[`BENCHMARK_COVERAGE.md`](BENCHMARK_COVERAGE.md)): 2437 controls — **1286** fixed with
no input, **600** fixed from a value the operator gives, **71** scored with no fix and
the module's own reason why it cannot have one, **0** scored with no fix and no reason,
**480** the document itself reports for review. The backlog file
(`tests/benchmark_backlog.json`) is empty and both directions are enforced: a new
scored control without a fix fails, and a reason left behind after the control gained
a fix fails too.

## Next

Phase D is done (items 9, 15, 10, 14, 11, 12), with the product overview and training course
(b959ac1). The final verification is done (b3473cb): full test suite green, 54 pages checked in
English and every main page at phone width in both languages; the header, table and button
layout problems it found are fixed. In-app help for every page (fa and en, in the global search
too) was added on request before the bug list. Next: the bugs reported from testing.

## Known limits (shipped, documented, not yet improved)

- CVE recommended action, Windows: the KB number is not named; the action gives the fixed build and the
  CVE's page in Microsoft's Security Update Guide (the KB comes from MSRC data, not loaded yet, also for
  offline installations). Installing updates from NGCorion is not offered: it is advice and commands.

- Unknown devices: per-VLAN MAC tables on Cisco IOS are read for up to 64 VLANs per switch; on SNMP v3
  the switch must give the user the `vlan-<id>` contexts.
- Topology: an asset not polled over SNMP (or with more than 96 physical ports) still draws the generic
  port catalog of its type; a link to it is anchored on the catalog port with the same number.
- Unknown devices / topology: tested against snmpsim and net-snmp agents, not yet on real switches.
- Benchmark policy: a rule names a check by its number in the audit module; if a later benchmark
  version renumbers a check, the rule has to be asked for again under the new number.
- Compliance: checks are put in security domains from their titles (about 6% of the checks land in none
  and count only for secure configuration as a whole); the score is indicative, not a certification.
  National requirements are not shipped: the organisation adds them as its own standard.
- End of life: endoflife.date has no data for Cisco classic IOS, NX-OS or Sophos Firewall OS (they are
  defined as the organisation's own products); the edition of a Windows client (Enterprise, IoT, LTSC)
  is guessed from its name; the online update needs HTTPS to endoflife.date (a file import works
  without it).
- TLS certificates: services that switch to TLS with STARTTLS (SMTP 25/587, LDAP 389, RDP) are not
  checked; revocation (CRL/OCSP) is not checked; the name is checked only when a host name is known
  (asset host name or the service's server name).
- Global search: remediation finding titles are stored in English, so a Persian word does not find them
  (CVE ids, check numbers and asset names do); results are plain substring matches, not ranked by
  relevance beyond exact and prefix matches first.
- Outbound proxy: only plain (CONNECT) proxies; a proxy that opens TLS with its own CA is not
  supported (its certificate would have to be trusted for the feeds). Proxy authentication is Basic only
  (no NTLM/Kerberos). SMS, webhooks and mail never use it.
- Software updates: only appliances of 2.4.0 and later update in place (older ones are replaced by a
  new image once); going back is one step (to the version before the last update) and loses what was
  recorded since; the release server's certificate is not checked (signatures are); a package carries
  the backend image only (PostgreSQL and Traefik change with a new image); the online path is first
  usable with 2.5.0 (a 2.4.0 package is not newer than 2.4.0).
- Topology compare: only devices read over SNMP that run LLDP or CDP report links; a server that sends
  no LLDP, or a device without an SNMP credential, leaves its drawn links "cannot be checked". Two
  links between the same two devices are told apart by their ports. "Discovered" arranges itself and
  does not keep places dragged there. A PNG export of a very large map is scaled down to 16,000 pixels.
- API keys: a key sees what a user with the same permissions sees, including ownership rules (a
  non-administrator sees only the audit sessions it started); reads made with a key are not written to the
  audit trail one by one (its last use and address are kept on the key); behind a reverse proxy the
  address list sees the proxy's address.

## On the customer side

- Test the current `main` on the test server (172.16.120.85) and report bugs.
- Publish each tested release to customers: Actions > "Publish update to customers".
- Optional: the drafts of 2.1.0 to 2.4.0 are still drafts on GitHub; publish or delete them as wanted
  (deleting releases is not allowed from the development session; tags stay either way).
- Done by the owner, 2026-11-12: 2.5.0 tested and published (GitHub release and the update package on
  git.ngcorion.com); the leaked license of commit f8e140d revoked, history kept; the 2.0.0 draft
  deleted; a private pull mirror of this repository at git.ngcorion.com/falizadeh/ngcorion (an older
  manual copy kept as falizadeh/ngcorion-old). Updates read only falizadeh/ngcorion-releases.

## Done (newest first)

| Item | Commit |
|---|---|
| Version 2.5.0 | (this commit) |
| Topology: your map, discovered and compared; boxes, auto-arrange, export | (this commit) |
| Version 2.4.1 (not tagged; part of 2.5.0) | 8ca0362 |
| Security review 2.4.1: fixes | 63b107d |
| Outbound proxy for the feeds, the license server and software updates | 757db96 |
| Releases ship only the OVA | 0ba5e2b |
| Version 2.4.0 | 24317a4 |
| Signed software updates of the appliance (online, offline, scheduled, going back), publishing to git.ngcorion.com | (2.4.0) |
| Version 2.3.1 | c39cfaf |
| Appliance image: no directory keeps the build account's ownership | fd4657c |
| Version 2.3.0 | a71a256 (appliance not built) |
| SSH to the console menu | d62e332 |
| The appliance disk grows with the virtual disk | 645cc89 |
| The license server's certificate is not checked (signed answers are) | 0b573f9 |
| Version 2.2.2 | 9e705c4 |
| The license reaches every worker process (offline license file held after a reload) | 147bb27 |
| Version 2.2.1 | 8b73e39 |
| Version 2.2.0 | aed4519 |
| The OVA deploys on ESXi 6.5 and later | cb8dcdd |
| Storage in the SAFE checks, external networks on the topology and in designs | 27f7a7e |
| Users: one's own email and phone can be changed again | 6def5d7 |
| Benchmark policy for all 17 families, before their first audit | 9c4a9ce |
| Recommended action for CVE findings and upgrade plan per asset | d3d5f54 |
| Delivery policy for email and SMS, password reset code by SMS, sms.ir, time zone search | eaec020 |
| Version 2.1.2 | 6811f28 |
| Training and product documents brought up to date; overview and training course as PDF | c84e744 |
| Review of code annotations: references to deleted files, a wrong password rule, health route, unused lint suppressions, release examples | 17a34bc |
| Security review (OWASP WSTG): peer account takeover through its email, asset data without the Asset List permission, request body limit, error text in license activation, imported links | f95e62b |
| Two assets may share an IP: saved with a warning | e75dba6 |
| Restore preview names the device's refusal | 5e1ae2c |
| Version 2.1.1 | 4968377 |
| Review of every page and API call; fixes found by it | 7a971f1 |
| New Backup: every asset listed, device type detected from the asset; dialogs styled on their own | 75f55f0 |
| Architecture Validation: the topology against Cisco SAFE only (segmentation, edge, management, availability, visibility), with evidence; zone place in the network | 2c11d53 |
| One list of network zones: an asset's zone the same in Asset List, Risk, groups, alerts and reports; zone exposure score in Asset Requirements | 861c9b3 |
| SNMP address of a host; other addresses of an asset for syslog; assign an unknown sender | d87a0c1 |
| NOC: SNMP metrics retention and space in the app; usage of syslog and metrics against their limits | 4fe23da |
| Fix: syslog and NOC metrics storage budgets measure the stored rows, not the files | ca1fe8a |
| Assets: physical or virtual asset types; a virtual asset names its physical server | f2f7064 |
| Fix: assets save with empty serial, value and dates; last audit and last hardening dates kept automatically | b2394fc |
| Fix: risk detail Audit Findings shows hardening and verification status | ba63175 |
| Risk detail: Hardening Impact before/now (failed controls, audit risk, risk score) | b45ebff |
| Fix: Linux/Windows/SQL Server/Apache/MongoDB/benchmark hardening recorded; risk counts fixes already PASS | 5979e48 |
| Fix: OSV.dev HTTP 403 (refused by country) names a proxy, a mirror or an import | 4169673 |
| Fix: Linux SSH on systemd 257+ (OSC 3008 prompt marks) failed every command with "Pattern not detected" | 47a3603 |
| Fix: "Collect now" names a missing answer (timeout, server unreachable, 5xx without a message); a database error keeps its reason | 2133442 |
| Fix: Software "Collect now" says why it failed (WinRM login, WinRM not answering, after sign-in) | 36dfa01, 8f09502 |
| Fix: every page shows a refused request's own message (16 slices) | 6df50a8 |
| Fix: new scheduled discovery turned the page white; error boundary for every page | c279c0d |
| Fix: CVE update failed with DataError (NUL characters, long CPE criteria) | 192823c |
| Hardening overview rebuilt (needs attention, missing controls, impact in risk terms, reach) | 020f70c |
| Risk overview rebuilt (factor shares, zone by level, trend, incomplete scores, filtered risk list) | 1cab41f |
| Assets overview rebuilt (missing details, coverage, mix, filtered asset list) | de30dcb |
| Dashboard rebuilt (needs action, coverage, 90-day trends, top 10 with main factor) | 018d38a |
| In-app help (every menu page, fa and en; search inside it and from the global search) | 20c931a |
| 12 API keys (service account per key, scopes, expiry, address list, renew, revoke, expiry alert) | c7b6549 |
| 11 Global search (assets, IP, MAC, CVE, devices, findings, certificates, software, groups, users, reports, pages) | d90ec0f |
| 14 TLS certificates (scan, trust, expiry, weak key/signature, TLS 1.0/1.1, own CAs, remediation, risk, alerts, report) | d3edee3 |
| 10 End of life (catalog from endoflife.date, own products, remediation, risk, alerts, report) | fe425bd |
| Production image start: no plain methods on Pydantic models (guard test) | 6d7b258 |
| 15 Compliance with standards (PCI DSS, ISO 27001, NIST, own standards, report) | b262320 |
| 9 Benchmark policy (optional / excluded checks, four eyes, rescoring) | cfa38c5 |
| I1–I3 Bidi isolation, real ports on the map, Cisco per-VLAN MAC tables | 3ac5ec3, f0f10f8, 6ed4f95 |
| 8 Topology from LLDP and CDP | d91a854 |
| 6 Unknown devices (ARP / MAC tables), nine new icons | 2abccc5 |
| Version 2.1.0 | 9796218 |
| 7 NOC device health | 7ea62c9 |
| 13 Syslog, backup after a reported configuration change | (2.1.0) |
| 5 Asset 360 | (2.1.0) |
| 4 Scheduled configuration backups, diff, change alert | (2.1.0) |
| 1 Asset groups, tags, credential profiles, group audits, bulk edit | (2.1.0) |
| 3 Active Directory / LDAP sign-in | (2.1.0) |
| 2 Two-step sign-in (TOTP) | (2.1.0) |
