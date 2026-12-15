# Versions and releases

How NGCorion is versioned, tagged and delivered (configuration management and
delivery; the AFTA / Common Criteria classes ALC_CMC, ALC_CMS and ALC_DEL in
`docs/SECURITY_TARGET.md`).

## Version numbers

[Semantic Versioning](https://semver.org): `MAJOR.MINOR.PATCH`, with
`-rc.N` for a release candidate.

* PATCH — fixes only; MINOR — new features, compatible upgrades (database
  migrations run by themselves); MAJOR — an upgrade that needs a manual step.
* The version lives in one place, `VERSION` in `app/core/config.py`; the web
  UI's `front/package.json` carries the same number. `/health` reports it,
  and backups record it.

## Tags

Every release is an annotated git tag `vX.Y.Z` (or `vX.Y.Z-rc.N`) on `main`,
and it must equal `VERSION` (the appliance workflow refuses a mismatch).
Tags are never moved or deleted once pushed; a fix gets a new number.

| Tag | Commit | |
|---|---|---|
| `v2.0.0` | `7f5be33` | 2026-10-04; not on GitHub as a tag yet. The draft release "NGCorion 2.0.0 appliance" was built from `11f65b0` (20 commits later, before VERSION moved on), so it is not this commit |
| `v2.1.0` | the "Version 2.1.0" commit | 2026-10-17; first release with the license server key built in (`02f8c805e424e285`). The release candidate `2.1.0-rc.1` was never tagged |
| `v2.1.1` | `5e1ae2c` | 2026-10-24; tagged by the Release tag workflow, without an appliance build |
| `v2.1.2` | the "Version 2.1.2" commit | 2026-10-24; security review (OWASP WSTG) fixes, documents up to date; tagged with the appliance build |
| `v2.2.0` | the "Version 2.2.0" commit | 2026-10-27; storage and external networks in the SAFE checks, CVE recommended actions, email/SMS delivery policy and sms.ir, benchmark policy for all 17 families; the OVA deploys on ESXi 6.5 and later (hardware version 13) |
| `v2.2.1` | the "Version 2.2.1" commit | 2026-10-31; the appliance makes its web administrator again (the password chosen at setup signs in), audit result conformity over the scored checks, dnspython 2.9.0 |
| `v2.2.2` | the "Version 2.2.2" commit | 2026-10-31; an offline license file installed on the appliance holds after a reload (every worker process loads a license change) |
| `v2.3.0` | the "Version 2.3.0" commit | 2026-10-31; its appliance build failed (sudoers directory owned by the build account) and was never published; the license server's certificate is not checked (product decision; signed answers are), appliance disk grows with the virtual disk, SSH to the console menu |
| `v2.3.1` | the "Version 2.3.1" commit | 2026-10-31; 2.3.0's changes with the appliance build fixed (the image's files no longer keep the build account's ownership) |
| `v2.4.0` | the "Version 2.4.0" commit | 2026-11-10; signed software updates of the appliance (online from git.ngcorion.com or uploaded), the installer service; the last image customers must deploy |
| `v2.5.0` | the "Version 2.5.0" commit | Topology map as drawn, as discovered over LLDP/CDP and compared, with location boxes, auto-arrange and SVG/PNG/draw.io export; outbound proxy in the web interface; only the OVA is shipped; security review (OWASP WSTG) fixes; the first version installed as an update package. 2.4.1 (commit `8ca0362`) was never tagged: it is part of 2.5.0 |
| `v2.5.1` | the "Version 2.5.1" commit | Docker inside the appliance moves to 100.127.248.0/21 (devices at 172.17/172.18 were unreachable: discovery found no open port, WinRM could not connect), with a console item to change it; discovery and WinRM name an unreachable internal address; a refused WinRM password is not tried three times |
| `v2.6.0` | `57c29cee` | 2026-11-30; VMware inventory sync (any number of vCenters and standalone ESXi hosts, 6.5 U3 up, read-only, approval queue, the license counted before a sync writes), with each machine's datacenter, cluster and folder and a queue that filters by them; the inventory agent (one-time enrolment, Ed25519-signed reports, Linux and Windows binary); the IP address register (as many networks as you have, nested if your site is, the most specific network owning each address, the DHCP pool counted apart from the inventory); NOC SNMP polling survives a lost packet and a failed sweep; dnspython 2.9.2, opentelemetry-api 1.45.2 |
| `v2.7.0` | the "Version 2.7.0" commit | 2026-12-01; every hardening run inside a device-side rollback (arm, apply unsaved, prove the access on a fresh connection, then keep or revert), for Cisco IOS, FortiGate, Linux, Apache, MongoDB, nginx, Windows Server and SQL Server, on every path including Harden All and FortiGate's manual fixes; a family without a rollback is refused unless the operator acknowledges, which is the default rather than a list of exceptions; each run recorded in `hardening_runs` and readable at `/api/hardening/runs`; the agent goes out inside the appliance and on every release, so installing it needs no Go toolchain; react-router-dom 7.18.7 and cross-spawn 7.1.2 |
| `v2.7.1` | the "Version 2.7.1" commit | 2026-12-02; worker count and database pool are settings (`NGCORION_WORKERS`, `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `POSTGRES_MAX_CONNECTIONS`) instead of baked into the image, with a console item on the appliance to set them and a sizing table per inventory size in the admin guide; the appliance build compiles the inventory agent before the image, so `agent-dist` is always present |
| `v2.8.0` | the "Version 2.8.0" commit | 2026-12-03; delegated operators: a user's reach can be limited to the assets an administrator hands over (single assets, static groups, zones, locations, owners and a network range for discovery, materialised into `asset_scope_assets`, with a dynamic group refused and a preview before saving), enforced on every layer - write gates, ORM reads, raw-SQL dashboards (main, assets, risk, hardening, audit, security score), dependent tables (backups and restores, remediation and acceptances, drift, compliance, syslog, hardening runs, asset groups, agents), exports, search, reports and alerts - with 404 for an asset outside it; a limited operator signs in with a granted credential profile instead of the device password; VMware inventory, IPAM, capacity design, topology neighbour discovery, architecture analysis and the poll-all sweep are organization-wide and answer 403 for them; licence use stays organization-wide on purpose |
| `v2.9.0` | the "Version 2.9.0" commit | 2026-12-10; tagged but never published - the range it sits on had never passed CI, and it ships 64 labels of the new families without their Persian; its changes are in 2.9.1, and its appliance build stayed a draft. The CIS coverage completed: 18 new families (35 asset types in all, 2,437 controls) and each host scored against the document of its own version (Windows 2008 R2, 2012, 2012 R2, 2016, 2019, 2022, 2025 and the Stand-alone sets; Linux CIS and DISA STIG; Docker, IIS, ESXi, Oracle, MySQL/MariaDB, PostgreSQL, Redis, Apache 2.2/2.4, MongoDB, Exchange, SharePoint, Tomcat), every control's remediation a required operator parameter rather than a sentence of guidance, and organisational benchmarks; `audit_sessions.benchmark_version` records the document a session was scored against; an asset records the services it provides (18, from the audit catalog) and the audit and hardening pickers list it under them; Windows and Linux virtual machines are targets of their own; the product overview's figures brought in line with the code |
| `v2.9.1` | the "Version 2.9.1" commit | 2026-12-10; 2.9.0's changes with its defects fixed: the 64 missing Persian labels of the eighteen new CIS families and the custom benchmark page, the lint errors the new modules carried, and the shared service component split so an edit no longer drops the page's state; the release customers get |
| `v2.9.2` | the "Version 2.9.2" commit | 2026-12-11; verified Windows and Linux inventory-agent installers, bounded agent requests, delegated-agent scope enforcement, authenticated installer downloads, safe validation errors, session-policy enforcement on licensed administration, fresh-document sign-out, and expanded authentication-boundary regression coverage; its dependency audit failed, so use 2.9.3 for release instead |
| `v2.9.3` | the "Prepare NGCorion 2.9.3 release" commit | 2026-12-11; replacement for 2.9.2 with the unused frontend development dependency `json-server` and its `@tinyhttp` dependency chain removed |
| `v2.9.4` | the "Prepare NGCorion 2.9.4 release" commit | 2026-12-12; the VMware approval queue opens again (the snapshot a sync stores as JSON text was validated as an object, so the list answered 500 while its count stayed right), and a port typed into the vCenter address is separated from the host instead of silently skipping certificate trust-on-first-use |
| `v2.9.5` | the "Prepare NGCorion 2.9.5 release" commit | 2026-12-14; a discovered virtual machine arrives with everything vSphere knows about it (each property read under the path it was requested with), templates stay out of the approval queue, the queue's Details record, the two `vwm-`/`vmw-` selectors that lost the table padding and the red stopped-sync state, and an update package uploading past the 32 MB JSON limit |
| `v2.9.6` | the "Prepare NGCorion 2.9.6 release" commit | 2026-12-15; the IPAM and VMware dialogs draw in the network scan dialog's theme (one shared `Modal.jsx` frame with a titled header, close cross, scrolling body and a ruled footer), and an appliance lists new releases again when the server names their files over plain http |

## Making a release

1. `main` is green in CI (tests, lint, build, dependency audit).
   `TRUSTED_LICENSE_KEYS` in `app/core/license_keys.py` holds the license
   server's public key; the Release tag and appliance workflows refuse to tag or
   build without it, since such a build refuses every license.
2. Set `VERSION` and `front/package.json` (`npm version X.Y.Z --no-git-tag-version`
   in `front/`), and give the `CHANGELOG.md` section its number and date.
3. Commit and push, then tag: GitHub → Actions → **Release tag** → Run workflow
   with the version (it refuses a version that differs from the code, and never
   moves an existing tag). Or by hand:

   ```sh
   git tag -a vX.Y.Z -m "NGCorion X.Y.Z"
   git push origin vX.Y.Z
   ```
4. The tag starts `.github/workflows/appliance.yml` (the Release tag workflow
   starts it itself): it builds the OVA and the signed
   update package from that commit, the software bill of materials (CycloneDX, Python and
   web UI), the Persian documents as PDF (user and admin guides, security
   architecture, Security Target, product overview, training course;
   `scripts/docs_pdf.py`) and `SHA256SUMS`, and
   attaches them to a **draft** GitHub release. CI prints the same PDFs on
   every push (artifact `ngcorion-docs-fa-pdf`). A documents-only fix after the
   tag is not rebuilt into that release, since the tag is never moved: the
   drafts's PDFs keep the tree the tag points at, and the fix ships with the
   next version (CI's artifact already carries it).
5. Try the images (at least VMware ESXi), then publish the draft.
6. Customers: GitHub → Actions → **Publish update to customers** → Run workflow
   with the version. It takes the signed `ngcorion-X.Y.Z.ngcupd` and its
   manifest files from the published GitHub release, checks the signature with
   the key built into that version, and makes the release `vX.Y.Z` in the
   public repository `falizadeh/ngcorion-releases` on git.ngcorion.com (token:
   secret `GITEA_RELEASE_TOKEN`), with the CHANGELOG section as notes.
   Appliances that check online list it from there; offline customers
   download the package from its release page. It never deletes anything:
   run again, it uploads only what is missing. **Release channel check**
   tests the key, the token and the server beforehand.

## Update signing key

Update packages are signed with an Ed25519 key. Its public half is built
into the code twice (`app/core/update_keys.py`, and
`appliance/ngcorion_appliance/update_keys.py` for the installer), key id
`ad00eaa5146adde1`. The private half exists only in the repository secret
`UPDATE_SIGNING_KEY` and in the owner's offline copy; it is never committed,
written to disk by the build, or sent anywhere else. A new key is added
next to the old one in both files and shipped in a release signed with the
old key, before packages are signed with the new one.

## Delivery and its verification

The customer receives the files of the release and checks them against
`SHA256SUMS` before importing (`sha256sum -c SHA256SUMS`); files over 2 GiB come
in parts, joined as the release notes describe. Everything in an image is
built from the tagged commit by the workflow, on GitHub's runners, with pinned
base images and locked dependencies (`uv.lock`, `front/package-lock.json`).
