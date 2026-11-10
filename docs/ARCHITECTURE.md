# NGCorion architecture

This document explains how the parts of NGCorion fit together: what runs
where, how a request is handled, how an audit and a hardening run work, and
where state lives. The developer guide ([DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md))
builds on it with conventions and step-by-step recipes.

## 1. Runtime

```
 browser ──HTTPS──> Traefik ──HTTP──> backend container (uvicorn, 4 workers)
                                        ├─ FastAPI app (app/main.py)
                                        │    ├─ /auth/*, /api/*  JSON API
                                        │    └─ everything else: the built React app (front/dist)
                                        ├─ background tasks (one leader worker, see 5.)
                                        └─ outbound: SSH / WinRM / HTTPS to audited devices,
                                           SNMP (NOC), NVD/OSV feeds, SMTP/SMS/webhooks, license server
                                      PostgreSQL (all state)
```

- The backend serves the frontend itself (same origin), so the browser never
  needs CORS. `BACKEND_CORS_ORIGINS` exists only for a separately hosted UI.
- Production runs uvicorn with several workers. Every worker serves requests,
  but each background loop runs in exactly one of them (section 5).
- `entrypoint.sh` drops root to UID 10001, applies `alembic upgrade head`,
  then starts the server.
- The backend image carries all code and the built frontend, root-owned and
  read-only for UID 10001; nothing of a checkout is mounted. The `app`
  package in it is compiled to native modules (Cython,
  `scripts/compile_app.py`), with no `.py` source of the licensing,
  permission or feature code; three schema-only modules stay source. The
  installation's settings and secrets come from its `.env` as environment
  variables (`env_file` in `docker-compose.yml`).

## 2. A request, end to end

Middleware, outermost first (`app/main.py`):

1. **SecurityHeadersMiddleware** (`app/middleware/security_headers.py`):
   CSP, X-Frame-Options DENY, nosniff, HSTS over HTTPS, `no-store` on the
   API. It is outermost so even short-circuited responses carry the headers.
2. **CORSMiddleware**: explicit, validated allowlist only.
3. **LicenseMiddleware** (`app/middleware/license_middleware.py`): refuses
   `/api/*` while no valid license is known (login, health and license
   endpoints pass through). The license state comes from the license server
   and is cached on disk, with offline rules (own plan 48h, then the pilot).
   See section 9.
4. **MaintenanceMiddleware**: turns requests away while a system-backup
   restore swaps the database.

Then the route's dependencies (`app/core/dependencies.py`):

- `get_current_user` decodes the bearer JWT (PyJWT, HS256), refuses
  revoked tokens (server-side logout, table `revoked_tokens`) and tokens
  whose password fingerprint (`pwv` claim) no longer matches (password
  changed), then loads the user from the database. Role and permissions
  always come from the database, never from the token. An account whose
  password was chosen by someone else (`users.must_change_password`) only
  reaches the password-change and session endpoints. A bearer token that
  starts with `ngk_` is an API key instead (`app/core/api_keys.py`): its
  secret's SHA-256 is compared in constant time, revoked or expired keys and
  addresses outside the key's list are refused, and the request continues
  as the key's own service account (`users.auth_source = 'apikey'`, role
  user), whose permission rows are the key's scopes - so every permission
  and ownership rule applies unchanged. Two-step sign-in, password age and
  idle sessions do not apply to a key; the license check does.
- `require_permission(module, "read" | "write" | "delete")` checks the
  per-module permission table (`app/models/user_permission.py`, `ModuleEnum`).
  Admins pass every check. The frontend mirrors the same module list in
  `front/src/components/UserManagement/permissionModules.js`.
- `require_admin`, `require_admin_or_manager` are role checks for
  administration endpoints.
- Audit sessions are owned: `assert_session_access` / `owner_scope` let a
  non-admin see only their own sessions (404 for anyone else's). Listings,
  counts, histories and statistics filter with `owned_sessions`; a hardening
  request that names a session, a finding or an action goes through
  `require_own_session`, `require_own_result` or `require_own_action`.
- The license's asset limit (`app/core/asset_entitlement.py`): every audit
  and hardening entry point calls `require_licensed_asset` before it connects
  to the target, the code that adds assets calls `check_asset_capacity` (bulk
  adds: `remaining_capacity`), and a `before_flush` guard refuses any other
  insert past the limit. Refusals are 403 with `X-Asset-Limit`.

Every state-changing action is written to the audit log
(`app/models/security_audit_log.py`, `log_action`).

## 3. Code layout (backend)

| Path | Contents |
|---|---|
| `app/main.py` | App factory: middleware, every router, lifespan (startup checks, background tasks) |
| `app/core/` | Settings (`config.py`), DB session (`database.py`), auth (`security.py`, `dependencies.py`), rate limiters, encryption of stored secrets (`credential_crypto.py`), SSH host-key and TLS certificate pinning (`ssh_host_keys.py`, `tls_pins.py`), hardening parameter validation (`hardening_param_security.py`), the target catalog (`target_catalog.py`), leader election for background loops (`singleton.py`), license client and state |
| `app/models/` | SQLAlchemy models, one file per domain; `__init__.py` imports them all so Alembic and relationships see every table |
| `app/modules/<area>/` | One package per feature, usually `router.py` (HTTP), `service.py` (logic), `schemas.py` (Pydantic), plus engines, collectors and parsers |
| `app/modules/benchmark/` | The shared audit/hardening engine of the newer target modules (section 4) |
| `app/modules/shared/` | Pieces shared by the older target modules (hardening router helpers, audit logging) |
| `app/utils/` | Excel import/export, device classification of assets |
| `alembic/versions/` | Migrations; the schema changes only through them |

Target modules come in two generations:

- **Older modules** (`cisco`, `fortinet`, `linux`, `windows`, `apache`,
  `mongodb`, `mssql`) each have their own `audit/` and `hardening/`
  packages: SSH or WinRM client, command list, rules, command templates,
  parameter metadata, executor.
- **Benchmark modules** (`active_directory`, `dns_server`, `dhcp_server`,
  `iis`, `docker`, `kubernetes`, `mysql`, `esxi`, `nginx`, `sophos`) only
  declare what is specific to the target (section 4); the engine supplies the
  routers, sessions, scoring, hardening flow and logging.

## 4. The benchmark engine (audit and hardening)

A benchmark module is a `ModuleSpec` (`app/modules/benchmark/spec.py`)
registered in `app/modules/benchmark/registry.py`. It declares:

| Field | Meaning |
|---|---|
| `key`, `device_type` | API path segment and the `DeviceType` stored on sessions |
| `connector` | How to reach the target: a key of `CONNECTORS` in `benchmark/connectors.py` (WinRM, SSH with sudo, SSH without sudo for ESXi, the Sophos XML API, ...) |
| `collect(conn) -> str` | Runs read-only commands and returns one text **dump** made of sections (`===SECTION:NAME===`). Secrets are redacted before storage (`redact`). |
| `rules_for(dump)` | The `BenchmarkRule`s that apply to this target (version and role are detected from the dump) |
| `templates` | A `TemplateSet`: per check, the statements that fix it, the statements that verify the fix, and typed parameters (`ParamMeta`) |

**Audit** (`benchmark/audit_service.py`): connect, `collect`, store the
dump, evaluate every rule (`rules.evaluate`): each rule reads its sections and
returns pass/fail/manual with evidence. The session, results and score go to
the database; software found on the way goes to the software inventory.

**Hardening** (`benchmark/hardening_service.py`, `templates.py`):

1. Parameters are validated (`TemplateSet.validate`): numbers by range and
   substituted in canonical form, options against their list, text against
   a deny-list of shell characters and an optional regex. Credentials are
   used for the run and never stored.
2. Optional backup of the current configuration (`backup`).
3. The fix statements run; a fix counts as successful only if no statement
   reported an error (`FAILURE_PREFIXES`) **and** the verify statements
   print `PASS`.
4. "Harden All" runs many checks in one connection with the same rules.

Modules whose changes are structured edits rather than shell commands use a
small statement language executed by their connection object, for example
`NGX:` (NGINX configuration edits with `nginx -t` and rollback,
`app/modules/nginx/edit.py`) and `SFOS:` (Sophos read-modify-write over the
XML API, `app/modules/sophos/edit.py`).

Device identity is pinned: SSH host keys on first use (or strictly, see
`SSH_HOST_KEY_POLICY`) and HTTPS certificates of API-managed devices
(`tls_pins.py`); a changed key or certificate is refused before any
credential is sent. See [SSH_HOST_KEY_VERIFICATION.md](SSH_HOST_KEY_VERIFICATION.md).

**After the audit.** The organisation's benchmark policy (`app/modules/audit_policy`)
marks results optional or excluded and rescores the session (the module's own
score stays in `raw_*`). Compliance with standards (`app/modules/compliance`)
reads the latest audit of every asset and benchmark without those results:
every check is put in security domains from its title (`domains.py`), and a
requirement of a standard (`standards/*.json`, or the organisation's own in
the database) is evidenced by the checks of its domains, topics or numbers.
Scores are computed on request, grouped by check in SQL; nothing is stored but
the standards, the administrator's domain corrections and hand assessments.

**End of life.** `app/modules/eol` matches what runs on an asset (the os,
firmware and service items of the software inventory, else the OS typed on
the asset, plus entries made by hand) to a release cycle of the catalog: the
built-in `catalog.json` (generated from endoflife.date by
`scripts/eol_catalog.py`), overridden per product by an online update or a file
import, plus the organisation's own products (`eol_products`). The status
(unsupported, paid extended support only, ending, supported) is computed on
request from today's date; remediation (source `eol`), the risk score's
vulnerability factor, two alert events and a report read the same evaluation.

**Global search.** `app/modules/search` answers the header's search box
(`GET /api/search`): assets (name, address, MAC in any notation, serial),
CVE ids, unknown devices, remediation items, TLS services, software, asset
groups, users and reports, each kind only when the user may read its module
(and reports only among those the archive shows the user). Plain ILIKE
queries, at most a few results per kind; the menu's own pages are matched in
the browser.

**TLS certificates.** `app/modules/tls` scans the TLS ports of the assets (the
configured list plus open ports discovery saw with a TLS service) with plain
handshakes only (`scanner.py`: OpenSSL verification against certifi and the
organisation's CAs, then an unverified handshake to read an untrusted
certificate, then TLS 1.0 / 1.1 probes), in the SingletonTask `tls-scan`.
`tls_endpoints` keeps the last certificate per service; `checks.py` judges it
when read (expiry, trust, name, key, signature, old protocols), so the
problems follow today's date. Remediation (source `tls`), the risk score's
vulnerability factor, two alert events, the asset page and a report read that
judgement.

## 5. Background work

Started in the lifespan of `app/main.py`, each wrapped in a `SingletonTask`
(`app/core/singleton.py`): every worker competes for a Postgres advisory
lock named after the task, and only the holder runs the loop. If that worker
dies, its connection drops, the lock is released and another worker takes
over within 30 seconds.

| Task | Module | What it does |
|---|---|---|
| job-scheduler | `scheduling` | Runs scheduled discoveries, audits and group backups (credentials stored encrypted, or a credential profile) |
| noc-poller | `noc` | Polls devices over SNMP; interface status and metrics; device health (CPU, memory, disk, temperature from HOST-RESOURCES / UCD / ENTITY-SENSOR / Cisco / FortiGate MIBs, `app/modules/noc/health.py`) and restarts (`noc_device_reboots`); after each round, when due (default every 15 minutes), reads the ARP and MAC (bridge) tables of the monitored devices to find addresses that are no asset (`neighbors.py` walks, `endpoints.py` merge/match/record under an advisory lock, `oui.py` maker and type guess; `noc_network_endpoints`, `noc_discovery_sources`); and, every 60 minutes by default, the LLDP / CDP neighbour tables (`lldp.py` walks, `topology_discovery.py` match/record/link under an advisory lock; `noc_topology_neighbors`, `noc_topology_sources`, `topology_links.origin`) |
| noc-metrics-retention | `noc` | Rolls raw samples up and evicts old ones |
| cve-auto-update | `cve` | Daily CVE/KEV/EPSS and distribution-advisory updates |
| alert-engine | `alerts` | Evaluates alert rules, sends notifications |
| remediation-sync | `remediation` | Keeps remediation items in step with findings |
| audit-policy | `audit_policy` | Scores completed audits under the benchmark policy, ends expired rules |
| report-worker | `reports` | Builds queued and scheduled reports |
| system-backup | `sysbackup` | Scheduled backups of the NGCorion database and files |
| directory-check | `directory` | Checks directory (AD/LDAP) accounts every 15 minutes |
| group-runs | `asset_groups` | Group audits and group configuration backups: a database queue, several assets at a time in a thread pool; resumes after a restart. A backup run compares each configuration with the previous backup (`app/modules/backup/changes.py`) and prunes duplicate backups past the retention period (`retention.py`) |
| syslog-intake | `syslog` | Syslog listener (UDP/TCP 5514 in the container, 514 on the host) while turned on: messages from registered assets only, rate and size limits, batched writes, hourly retention by age and disk budget; configuration changes devices report (Cisco `CONFIG_I`, FortiGate) become one-asset backup runs with the covering backup schedule's profile (`config_changes.py`, every 10 s) |

The license heartbeat runs in every worker (each keeps its own license
state). `/api/system/health` (admin) shows whether each task is running.

## 6. Data and secrets

- **PostgreSQL** holds everything. The schema is managed by Alembic only
  (`alembic upgrade head`), and CI checks that there is a single head.
  (`Base.metadata.create_all` still runs at import for development
  databases, so a new table must still get a migration.)
- **Device credentials** given for an audit or hardening run are used and
  forgotten. Credentials that must be kept (scheduled jobs, SNMP, SMTP/SMS,
  backup destinations) are encrypted with keys derived from `SECRET_KEY` per
  purpose (`app/core/credential_crypto.py`, HKDF + Fernet).
- **Passwords** of users: bcrypt. Password-reset codes: only their SHA-256
  is stored, with expiry and attempt limits.
- **Files**: report archive, system backups (`BACKUP_DIR`), CVE data,
  pinned SSH host keys and TLS certificates (next to the known-hosts file),
  license files (`LICENSE_STORAGE_DIR`).

## 7. Frontend

- React 18 + Vite, plain JavaScript (JSX), Redux Toolkit, react-router v6.
- `src/main.jsx` mounts the app; `src/App.jsx` declares routes, each wrapped in
  `RequirePermission`; pages are lazy-loaded through `src/components/routePages.jsx`.
- `src/components/DashboardLayout.jsx` is the shell (sidebar, header,
  alerts bell, user menu) and renders the page in `<Outlet />`.
- `src/store/*Slice` hold server data per area; requests go through the one
  axios instance `src/config/api.js`, which attaches the token and turns
  401/403 into logout, license, asset-limit and permission events.
- **i18n** (`src/i18n/`): every UI string is `t("English text")`; Persian
  translations live in `src/i18n/locales/fa/<area>.json` and
  `npm run i18n:check` fails CI if one is missing. Sentences the API sends
  in English are translated at display time by `tb()` (`i18n/backendText.js`).
  Persian switches the document to RTL and uses Persian digits for numbers
  (`n()`).
- Styles are plain CSS per area under `src/assets/`; there is no CSS-in-JS.

## 8. Tests and CI

- `tests/` is a pytest suite run against a real PostgreSQL with every
  migration applied. Devices that cannot run in CI are emulated
  (`tests/fake_esxi.py`, `tests/fake_sophos.py`, `tests/benchmark_fakes.py`)
  or tested on captured dumps (`tests/mock_data/`). Tests against real
  instances (Docker, MySQL, NGINX, Kubernetes) are opt-in through
  environment variables and skipped otherwise.
- `front/` has Vitest + Testing Library tests, ESLint (no warnings allowed),
  the translation check and the production build.
- `.github/workflows/ci.yml` runs all of it plus the dependency
  vulnerability check on every push; Dependabot proposes updates.

## 9. Licensing

The license server (separate repository) decides; NGCorion only acts on
answers it can prove came from it.

- **Signed answers.** Every answer (activate, validate, heartbeat)
  carries a token signed with the license server's Ed25519 private key.
  `app/core/license_token.py` verifies it against the public keys built into
  `app/core/license_keys.py` (code, not configuration, so it cannot be swapped
  in `.env`), and checks that it is about this license key and this machine and
  echoes the nonce of the request. The license state is built from the signed
  claims only (`claims_to_state`); the unsigned fields beside the token are
  ignored. An answer that does not verify is a rejection
  (`LicenseAnswerUntrusted`), never an outage.
- **Machine binding.** `app/core/machine_fingerprint.py` computes the
  fingerprint here, from the hardware/VM UUID (copied by `entrypoint.sh` as
  root) and the host's `/etc/machine-id` (mounted by docker-compose). The
  license server binds a license to one fingerprint. Installations activated
  by releases before signing carried the license server's own fingerprint; the
  client re-activates them once with the real one.
- **What a license entitles.** A number of assets (`max_assets`: the plan's
  assets plus 50 per add-on pack, or unlimited), counted over the whole
  inventory. Assets are not added beyond it; while the inventory is larger
  (after the offline fallback, or a smaller plan), audits and hardening run
  only on the first `max_assets` assets by id (the oldest), from the API and
  from the scheduler. Audits and hardening runs are not counted. The hourly
  heartbeat reports the asset count to the license server; an activation
  sends one at once (`start_heartbeat(client, beat_now=True)`), so the count
  is there from the start.
- **Offline, and the cache.** Without a signed answer the license's own plan
  holds for 48 hours; then NGCorion runs as a pilot license (5 assets) for 30
  days; then it locks. The next signed answer puts the plan back; the license
  server never changes a license for being offline. These numbers are code
  (`app/core/license_state.py`), not configuration. The windows count from
  the token's signed issue time; the on-disk cache stores that token and is
  re-verified at startup. A clock that goes backwards (to stretch the window)
  or a license past its signed expiry makes the state invalid.
- **Offline (air-gapped) licenses.** For a server that never reaches the
  license server: the License page (or the first-run screen) writes a request
  file (license key, this machine's fingerprint, asset count); the license
  server's admin signs a license file for it (typ `offline`, bound to this
  machine, `offline_until` one year, never past the license's expiry); the
  uploaded file is verified like any signed answer and stored. From then on
  validation and the heartbeat answer from the file without any network call
  (`LicenseClient.validate`/`heartbeat`), the 48-hour/pilot rule does not
  apply, and the license ends at `offline_until` until a renewed file is
  installed. `/api/license/offline/request` and `/offline/install` follow the
  activation rule: open while no license is valid, administrators only after.
- **Address.** The license server is `https://lic.ngcorion.com`, built into
  the code next to the signing keys (`app/core/license_keys.py`) and verified
  against the public certificate authorities; it cannot be configured. The
  requests carry the license key and organization token, so only https is used.
- **Limits.** Someone who can change NGCorion's own code on the server can
  still remove these checks; signing stops configuration-level bypasses (a
  fake server, an edited cache), not code modification.

## 10. The virtual appliance

`appliance/` builds NGCorion as a VM image (OVA, VHDX, qcow2): Ubuntu 24.04
LTS, Docker, the three container images (backend, PostgreSQL, Traefik) preloaded, and the same
`docker-compose.yml` under `/opt/ngcorion` (with `docker-compose.appliance.yml`
forbidding pulls). See `appliance/README.md`.

- **First start** (`appliance/ngcorion_appliance`, standard-library Python on
  tty1): network, host name, NTP and the web administrator (the license
  server is built in; the setup only checks it can be reached);
  the appliance generates its own `.env` secrets and web certificate. vCenter
  OVF properties can supply the same values.
- **Console**: a menu, never a shell. No SSH server, no login prompts, root
  locked, GRUB entries not editable; the build account and SSH are removed
  when the image is sealed.
- **Software updates** (2.4.0 and later): signed packages (`.ngcupd`: an
  Ed25519-signed manifest with the SHA-256 of the container image and of the
  files it may change) from the public release repository on
  `git.ngcorion.com` or uploaded on the web page. The web application
  (`app/modules/software_update`) verifies, stores and asks; it installs
  nothing itself. The host agent `ngcorion-updater` (root,
  `appliance/ngcorion_appliance/update.py`) shares only the spool
  `/var/lib/ngcorion-update` with it (request, status, history as JSON),
  verifies the package again with its own copy of the key, backs up the
  database, files and image, loads the image, writes only allow-listed
  files, restarts and checks `/health`; on failure it restores the previous
  version and database.
- **Identity**: the machine-id is emptied when the image is sealed, so every
  deployed appliance gets its own, and with it its own license fingerprint.
