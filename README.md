# NGCorion

NGCorion is a security hardening and compliance platform for an organisation's
own infrastructure. It keeps an inventory of assets, audits them against CIS
benchmarks and vendor hardening guides, applies the fixes it can (with backups
and verification), and tracks what is left: vulnerabilities (CVE and
distribution advisories), risk, remediation, reports and alerts.

| Area | What it does |
|---|---|
| Assets | Inventory (physical and virtual, other addresses, one list of network zones), groups and tags, discovery (nmap), software inventory and end of life, Asset 360, change history |
| Auditing | CIS/vendor benchmark audits of 17 target families (below), scheduled audits |
| Hardening | Single fixes and "Harden All" with parameters, preview, backup, verification and rollback |
| Vulnerabilities | CVE database (NVD, CISA KEV, EPSS; online or signed offline packages), distribution advisories (OSV), TLS certificates |
| Risk & remediation | Asset risk scores with hardening impact, remediation items with SLAs, risk acceptance workflow, benchmark policy and compliance mapping |
| Operations | Device configuration backups with change detection and restore, NOC (SNMP polling and health, syslog, unknown devices, LLDP/CDP topology), Architecture Validation against Cisco SAFE, alerts and notification channels, reports (PDF/Excel, scheduled, signed) |
| Platform | Users with per-module permissions, two-step sign-in, AD/LDAP, API keys, audit logs, license, system backup/restore, system settings, global search, in-app help, Persian and English UI |

Audited targets: Cisco IOS, FortiGate, Linux (Ubuntu, Debian, RHEL family),
Windows Server, Apache, MongoDB, MSSQL, Active Directory, Windows DNS Server,
Windows DHCP Server, IIS 10, Docker, Kubernetes, MySQL 8, VMware ESXi, NGINX
and Sophos Firewall.

## Repository layout

```
app/                  FastAPI backend (Python 3.13)
  main.py             application entry point: middleware, routers, background tasks
  core/               configuration, auth, security helpers, SSH/TLS pinning, license client
  middleware/         license enforcement, security headers
  models/             SQLAlchemy models (one file per domain)
  modules/<area>/     one package per feature: router, service, schemas, engine
  modules/benchmark/  the shared audit/hardening engine used by the newer target modules
alembic/              database migrations (the only way the schema changes)
front/                React 18 + Vite frontend (Redux Toolkit, react-router, i18next)
tests/                pytest suite (unit, integration against Postgres, emulators of devices)
docs/                 architecture, developer guide, security notes
deploy/, traefik/     production deployment (docker compose, reverse proxy, license server stack)
```

## Quick start (development)

Requirements: Python 3.13 with [uv](https://docs.astral.sh/uv/), Node 22,
PostgreSQL 16, and nmap for discovery.

```bash
# backend
uv sync --group dev
export DATABASE_URL=postgresql+psycopg://netease:<password>@localhost/netease_db
export SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")
uv run alembic upgrade head
uv run uvicorn app.main:app --reload --port 8000

# frontend (second terminal)
cd front
npm ci
VITE_BACKEND_URL=http://127.0.0.1:8000 npm run dev      # http://localhost:5173
```

The first administrator is created with `scripts/init_db.py`.

With Docker: `docker compose up -d --build` runs Traefik, Postgres and the
backend; see `docker-compose.yml` for the required environment. The backend
image carries all code and builds the frontend itself, so nothing of the
checkout is mounted into it. For live code during development add
`-f docker-compose.dev.yml`. Outside Iran, build with
`BASE_REGISTRY=docker.io PYPI_INDEX=https://pypi.org/simple` (the defaults
are the Iranian mirrors).

## Checks

The same checks run in CI (`.github/workflows/ci.yml`) on every push:

```bash
uv run pytest -q                       # backend, needs Postgres (DATABASE_URL)
cd front && npm run lint && npm test && npm run i18n:check && npm run build
```

## Documentation

Persian (for operators and the AFTA / Common Criteria evaluation):

- [docs/fa/PRODUCT_OVERVIEW.md](docs/fa/PRODUCT_OVERVIEW.md): معرفی محصول و همهٔ ماژول‌ها.
- [docs/fa/TRAINING_GUIDE.md](docs/fa/TRAINING_GUIDE.md): دورهٔ آموزشی گام‌به‌گام با مثال.
- [docs/fa/USER_GUIDE.md](docs/fa/USER_GUIDE.md): راهنمای کاربر.
- [docs/fa/ADMIN_GUIDE.md](docs/fa/ADMIN_GUIDE.md): راهنمای مدیر — نصب، پیکربندی امن و راهبری.
- [docs/fa/ARCHITECTURE.md](docs/fa/ARCHITECTURE.md): سند معماری امنیتی.
- [docs/SECURITY_TARGET.md](docs/SECURITY_TARGET.md): هدف امنیتی.
- [docs/fa/CHANGES_2.5_TO_2.9.md](docs/fa/CHANGES_2.5_TO_2.9.md): تحولات نسخه‌های ۲٫۵ تا ۲٫۹.

CI attaches PDF copies to every appliance release. To generate them locally in `dist/docs`,
install Pango, HarfBuzz and DejaVu (see `scripts/docs_pdf.py`), then run:

```bash
uv run --no-project --with-requirements scripts/requirements-docs.txt python -I scripts/docs_pdf.py
```

English (for developers):

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the pieces fit together.
- [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md): conventions, and step-by-step
  recipes (new API endpoint, new page, new audit/hardening target).
- [SECURITY.md](SECURITY.md): reporting, dependency checks, accepted exceptions.
- [docs/SSH_HOST_KEY_VERIFICATION.md](docs/SSH_HOST_KEY_VERIFICATION.md): how device
  host keys and TLS certificates are pinned.
- [docs/SECURITY_REMEDIATION_CHECKLIST.md](docs/SECURITY_REMEDIATION_CHECKLIST.md):
  the findings of the first security review and how each was closed.
