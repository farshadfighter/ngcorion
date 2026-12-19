# FortiGate CIS Benchmark Audit & Hardening Module

## Overview

This module audits FortiGate firewalls against the **CIS FortiGate Benchmark**
and applies guided hardening. The control catalog carries both benchmark
editions in `.cis-extract` and scores each host against the document for its
own FortiOS release:

- **7.0.x v1.4.1** — 55 controls (28 Automated / 27 Manual)
- **7.4.x v1.0.1** — 63 controls (48 Automated / 15 Manual), built from the
  base by adding, dropping, renumbering and re-designating controls
- **VDOM-aware**: each control is evaluated in the correct scope
  (`global`, per-VDOM, or management-VDOM) and, on VDOM-enabled devices, the
  per-VDOM controls are evaluated for every active VDOM.

The catalog is the single source of truth in
[`audit/rules.py`](audit/rules.py); the benchmark section ↔ control-ID mapping
lives in [`audit/cis_map.py`](audit/cis_map.py). The full checklist is
reproduced in [Audit Benchmark Checklist](#audit-benchmark-checklist) below.

## Architecture

```
app/modules/fortinet/
├── __init__.py
├── audit/
│   ├── ssh_client.py      # SSH client: VDOM discovery + scoped collection
│   ├── rules.py           # CIS control catalog: 7.0 base + 7.4 edition deltas
│   ├── cis_map.py         # CIS section ↔ control-ID mapping
│   ├── service.py         # Audit orchestration, scoring, per-VDOM evaluation
│   └── router.py          # FastAPI endpoints (/api/audit/fortinet/*)
├── hardening/
│   ├── ssh_executor.py    # Applies remediation commands over SSH
│   ├── command_templates.py
│   ├── command_parser.py
│   ├── parameter_metadata.py
│   ├── service.py         # Hardening orchestration + backup
│   └── router.py          # FastAPI endpoints (/api/hardening/fortinet/*)
└── README.md              # This file
```

## Scope model

FortiOS `show` omits values left at their default, and settings live in
different configuration contexts. Each control therefore declares a **scope**
that tells the SSH engine where to read it:

| Scope       | Read from                              | Notes                                            |
|-------------|----------------------------------------|--------------------------------------------------|
| `global`    | `config global` (or flat top-level)    | Read once per device                             |
| per-VDOM    | inside each `config vdom` / `edit <n>` | Evaluated once **per active VDOM**               |
| mgmt-VDOM   | the management VDOM (`root`) only      | Device-wide settings that live under a VDOM      |

Evaluation respects the "show omits defaults" behaviour:

- a secure setting that is **default-ON**  → pass when `set X disable` is **absent**
- a secure setting that is **default-OFF** → pass when `set X enable` is **present**
- numeric thresholds → compared against the control's documented default when the line is omitted

Manual controls cannot be reliably proven from config alone, so they run their
command and capture evidence for operator review. They are still scored; only
controls marked NOT_APPLICABLE (an applicability gate matched: feature off or
absent) are left out of the compliance percentage.

## Audit Benchmark Checklist

The catalogue is scored against the CIS document for the host's own FortiOS
release (`resolve_edition`): 7.0.x hosts get the **v1.4.1** document (55
controls), 7.4.x hosts get the **v1.0.1** document (63 controls, derived from
the base by the 7.4 deltas below). Sections 3.1 and 3.3 are not carried, and
`0.1` is a beyond-the-benchmark product check. Each row names the internal
control that backs the item, the scope it is read in, and the command it
inspects. **Type** is the benchmark's own classification.

### 0. Beyond the benchmark

| CIS § | Recommendation | Type | Level | Control ID | Scope | Reads |
|-------|----------------|------|-------|------------|-------|-------|
| 0.1 | Maximum login attempts and lockout period configured | Automated | L1 | `FG-USER-001` | per-VDOM | `get user setting` |

### 1. Network Settings

| CIS § | Recommendation | Type | Level | Control ID | Scope | Reads |
|-------|----------------|------|-------|------------|-------|-------|
| 1.1 | DNS server is configured | Automated | L1 | `FG-BL-043` | global | `get system dns` |
| 1.2 | Intra-zone traffic is not always allowed | Manual | L1 | `FG-NET-001` | per-VDOM | `show system zone` |
| 1.3 | Management services disabled on WAN interface | Manual | L1 | `FG-NET-002` | global | `show system interface` |

### 2. System Settings

| CIS § | Recommendation | Type | Level | Control ID | Scope | Reads |
|-------|----------------|------|-------|------------|-------|-------|
| 2.1.1 | Pre-Login Banner is set | Automated | L1 | `FG-BL-092` | global | `get system global` |
| 2.1.2 | Post-Login Banner is set | Automated | L1 | `FG-SYS-001` | global | `get system global` |
| 2.1.3 | Timezone is properly configured | Manual | L1 | `FG-SYS-002` | global | `get system global` |
| 2.1.4 | System time configured through NTP | Automated | L1 | `FG-BL-040` | global | `diagnose sys ntp status` |
| 2.1.5 | Hostname is set | Automated | L1 | `FG-SYS-003` | global | `get system global` |
| 2.1.7 | USB firmware/configuration installation disabled | Automated | L2 | `FG-SYS-005` | global | `get system auto-install` |
| 2.1.8 | Static keys for TLS disabled | Automated | L2 | `FG-SYS-006` | global | `get system global` |
| 2.1.9 | Global Strong Encryption enabled | Automated | L2 | `FG-BL-090` | global | `get system global` |
| 2.1.10 | Management GUI listens on secure TLS version | Manual | L1 | `FG-BL-005` | global | `get system global` |
| 2.1.6 | Latest firmware is installed | Manual | L2 | `FG-SYS-007` | global | `get system status` |
| 2.1.11 | CDN enabled for improved GUI performance | Manual | L2 | `FG-SYS-008` | global | `get system global` |
| 2.1.12 | Single CPU core overloaded event is logged | Manual | L1 | `FG-SYS-009` | global | `get system global` |
| 2.2.1 | Password Policy is enabled | Automated | L1 | `FG-BL-030` | global | `get system password-policy` |
| 2.2.2 | Admin password retries and lockout configured | Automated | L1 | `FG-PW-001` | global | `get system global` |
| 2.3.1 | Only SNMPv3 is enabled | Automated | L2 | `FG-BL-050` | global | `get system snmp sysinfo`, `get system snmp user` |
| 2.3.2 | Only trusted hosts allowed in SNMPv3 | Manual | L2 | `FG-SNMP-001` | global | `show system snmp user` |
| 2.4.1 | Default 'admin' password is changed | Manual | L1 | `FG-BL-021` | global | `show system admin` |
| 2.4.2 | Login accounts have specific trusted hosts | Manual | L1 | `FG-BL-020` | global | `show system admin` |
| 2.4.3 | Admin accounts have correct profiles assigned | Manual | L1 | `FG-ADM-001` | global | `show system admin` |
| 2.4.4 | Idle timeout is configured | Automated | L1 | `FG-BL-004` | global | `get system global` |
| 2.4.5 | Only encrypted access channels are enabled | Automated | L1 | `FG-BL-002` | global | `show system interface` |
| 2.4.6 | Local-in policies applied | Manual | L1 | `FG-LIP-001` | per-VDOM | `show firewall local-in-policy` |
| 2.4.7 | Default admin ports are changed | Manual | L1 | `FG-BL-007` | global | `get system global` |
| 2.4.8 | Virtual patching on the local-in management interface | Manual | L1 | `FG-LIP-002` | per-VDOM | `show firewall local-in-policy` |
| 2.5.1 | High Availability configuration is enabled | Automated | L2 | `FG-HA-004` | global | `get system ha` |
| 2.5.2 | Monitor Interfaces for HA is enabled | Automated | L1 | `FG-HA-005` | global | `get system ha` |
| 2.5.3 | HA Reserved Management Interface configured | Manual | L1 | `FG-HA-006` | global | `get system ha` |

### 3. Policy and Objects

| CIS § | Recommendation | Type | Level | Control ID | Scope | Reads |
|-------|----------------|------|-------|------------|-------|-------|
| 3.2 | Policies do not use 'ALL' as Service | Automated | L1 | `FG-BL-080` | per-VDOM | `show firewall policy` |
| 3.4 | Logging enabled on all firewall policies | Manual | L1 | `FG-BL-082` | per-VDOM | `show firewall policy` |

### 4. Security Profiles

| CIS § | Recommendation | Type | Level | Control ID | Scope | Reads |
|-------|----------------|------|-------|------------|-------|-------|
| 4.1.1 | Detect Botnet connections | Manual | L2 | `FG-IPS-001` | per-VDOM | `show ips sensor` |
| 4.1.2 | Apply IPS Security Profile to policies | Manual | L1 | `FG-UTM-003` | per-VDOM | `show firewall policy` |
| 4.2.1 | Antivirus definition push updates configured | Automated | L2 | `FG-AV-001` | global | `get system autoupdate schedule` |
| 4.2.2 | Apply Antivirus Security Profile to policies | Manual | L2 | `FG-UTM-002` | per-VDOM | `show firewall policy` |
| 4.2.4 | AI/heuristic based malware detection enabled | Automated | L2 | `FG-AV-003` | per-VDOM | `get antivirus settings`, `get antivirus heuristic` |
| 4.2.5 | Grayware detection enabled | Automated | L2 | `FG-AV-004` | per-VDOM | `get antivirus settings` |
| 4.2.3 | FortiGuard outbreak prevention database enabled | Automated | L2 | `FG-AV-005` | per-VDOM | `show antivirus profile` |
| 4.2.6 | Inline scanning with FortiGuard AI-Based Sandbox enabled | Manual | L1 | `FG-AV-006` | global | `get system fortiguard` |
| 4.3.1 | Botnet C&C Domain Blocking enabled in DNS Filter | Automated | L2 | `FG-DNS-001` | per-VDOM | `show dnsfilter profile` |
| 4.3.2 | DNS Filter logs all DNS queries and responses | Manual | L1 | `FG-DNS-002` | per-VDOM | `show dnsfilter profile` |
| 4.3.3 | Apply DNS Filter Security Profile to policies | Manual | L1 | `FG-DNS-003` | per-VDOM | `show firewall policy` |
| 4.4.1 | Block high risk categories on Application Control | Manual | L1 | `FG-APP-001` | per-VDOM | `show application list` |
| 4.4.2 | Block applications running on non-default ports | Automated | L2 | `FG-APP-002` | per-VDOM | `show application list` |
| 4.4.3 | Application Control related traffic is logged | Manual | L1 | `FG-APP-003` | per-VDOM | `show application list` |
| 4.4.4 | Apply Application Control Security Profile to policies | Manual | L1 | `FG-APP-004` | per-VDOM | `show firewall policy` |

### 5. Security Fabric

| CIS § | Recommendation | Type | Level | Control ID | Scope | Reads |
|-------|----------------|------|-------|------------|-------|-------|
| 5.1.1 | Compromised host quarantine enabled | Automated | L1 | `FG-FAB-001` | global | `show system automation-action` |
| 5.2.1.1 | Security Fabric is Configured | Automated | L2 | `FG-FAB-002` | global | `get system csf` |

### 6. VPN

| CIS § | Recommendation | Type | Level | Control ID | Scope | Reads |
|-------|----------------|------|-------|------------|-------|-------|
| 6.1.1 | Trusted signed certificate applied for SSL-VPN portal | Manual | L2 | `FG-VPN-SSL-003` | per-VDOM | `get vpn ssl settings` |
| 6.1.2 | Limited TLS versions enabled for SSL VPN | Manual | L2 | `FG-VPN-SSL-001` | per-VDOM | `get vpn ssl settings` |

### 7. Logs and Reports

| CIS § | Recommendation | Type | Level | Control ID | Scope | Reads |
|-------|----------------|------|-------|------------|-------|-------|
| 7.1.1 | Event Logging enabled | Automated | L2 | `FG-LOG-001` | per-VDOM | `get log eventfilter` |
| 7.2.1 | Log transmission to FortiAnalyzer/FortiManager encrypted | Automated | L1 | `FG-LOG-002` | global | `get log fortianalyzer setting` |
| 7.3.1 | Centralized Logging and Reporting configured | Automated | L2 | `FG-FAZ-001` | global | `get log fortianalyzer setting` |

**Base totals (7.0.x):** 55 controls — 28 Automated · 27 Manual.

### 7.4.x edition changes

| CIS § | Recommendation | Type | Level | Control ID | Scope | Reads |
|-------|----------------|------|-------|------------|-------|-------|
| 2.1.13 | Hostname is not displayed on the login GUI | Automated | L2 | `FG-SYS-010` | global | `get system global` |
| 2.3.3 | SNMPv3 query disabled per user | Automated | L2 | `FG-SNMP-003` | global | `get system snmp user` |
| 2.3.4 | SNMP trap for memory usage | Automated | L1 | `FG-SNMP-004` | global | `get system snmp sysinfo` |
| 2.5.4 | High Availability Group-ID configured | Automated | L2 | `FG-HA-007` | global | `get system ha` |
| 4.2.7 | CDR enabled for proxy mode on XLSB, OpenOffice and RTF | Automated | L2 | `FG-AV-007` | per-VDOM | `show antivirus profile` |
| 4.4.1 | Create a Web Filtering Profile | Automated | L1 | `FG-WEB-001` | per-VDOM | `show webfilter profile` |
| 4.5.1 | Block high risk categories on Application Control | Manual | L1 | `FG-APP-006` | per-VDOM | `show application list` |
| 4.5.2 | Block applications running on non-default ports | Automated | L2 | `FG-APP-007` | per-VDOM | `show application list` |
| 4.5.3 | All Application Control related traffic is logged | Manual | L1 | `FG-APP-008` | per-VDOM | `show application list` |
| 4.5.4 | Apply Application Control Security Profile to policies | Manual | L1 | `FG-APP-009` | per-VDOM | `show firewall policy` |
| 7.2.1 | Centralized Logging and Reporting configured | Automated | L2 | `FG-FAZ-002` | global | `get log fortianalyzer setting` |
| 7.3.1 | Log transmission to FortiAnalyzer/FortiManager encrypted | Automated | L1 | `FG-LOG-003` | global | `get log fortianalyzer setting` |
| 7.3.2 | Encrypt log transmission to syslog | Manual | L1 | `FG-LOG-004` | global | `get log syslog setting` |
| 7.3.3 | Encrypt log transmission to syslog | Manual | L1 | `FG-LOG-005` | global | `get log syslog setting` |

Dropped in 7.4 (present only in 7.0): 4.4.1, 4.4.2, 4.4.3, 4.4.4, 7.2.1, 7.3.1.

Designation changes in 7.4 (base 7.0 → 7.4):

| CIS § | 7.0 | 7.4 |
|-------|-----|-----|
| 2.1.3 | Manual / L1 | Automated / L1 |
| 2.1.4 | Automated / L1 | Manual / L1 |
| 2.1.10 | Manual / L1 | Automated / L1 |
| 2.1.11 | Manual / L2 | Automated / L2 |
| 2.1.12 | Manual / L1 | Automated / L1 |
| 2.3.1 | Automated / L2 | Automated / L1 |
| 2.4.1 | Manual / L1 / Default 'admin' password is changed | Automated / L1 / Remove default admin user and create one with another name |
| 2.4.4 | Automated / L1 / Idle timeout is configured | Automated / L1 / Admin idle timeout time is configured |
| 2.4.6 | Manual / L1 | Automated / L1 |
| 2.4.7 | Manual / L1 | Automated / L1 |
| 2.4.8 | Manual / L1 | Automated / L1 |
| 2.5.3 | Manual / L1 | Automated / L1 |
| 3.4 | Manual / L1 | Automated / L1 |
| 4.1.1 | Manual / L2 | Automated / L2 |
| 4.2.6 | Manual / L1 | Automated / L1 |
| 4.3.2 | Manual / L1 | Automated / L1 |
| 4.3.3 | Manual / L1 | Automated / L1 |
| 5.2.1.1 | Automated / L2 | Manual / L2 |
| 6.1.1 | Manual / L2 | Automated / L2 |
| 6.1.2 | Manual / L2 | Automated / L2 |

> Legend — **Automated**: verified programmatically from configuration.
> **Manual**: the command output is captured as evidence and the operator is
> asked to review it. Both kinds are scored (PASS/FAIL) like each other; only
> controls whose applicability gate matched (feature off/absent) are
> NOT_APPLICABLE and left out of the compliance percentage.

## VDOM-aware evaluation

1. The SSH client checks whether the device is VDOM-enabled
   (`is_vdom_enabled()`).
2. If it is, active VDOMs are enumerated (`enumerate_vdoms()`); the audit can
   target one VDOM or every VDOM.
3. `global` and `mgmt-VDOM` controls are evaluated once; per-VDOM controls are
   evaluated for each target VDOM, and each result is stored with its `vdom`
   label so the UI can group findings by VDOM.

## API endpoints

### Audit (`/api/audit/fortinet`)

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/audit/fortinet/vdoms/discover` | Discover active VDOMs before auditing |
| POST | `/api/audit/fortinet/execute` | Run the CIS audit (one VDOM or all) |
| GET  | `/api/audit/fortinet/sessions` | List audit sessions |
| GET  | `/api/audit/fortinet/sessions/{id}` | Session details + compliance summary |
| GET  | `/api/audit/fortinet/sessions/{id}/results` | Per-check results (incl. `vdom`) |
| DELETE | `/api/audit/fortinet/sessions/{id}` | Delete a session |

### Hardening (`/api/hardening/fortinet`)

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/hardening/fortinet/vdoms/discover` | Discover active VDOMs before hardening |
| POST | `/api/hardening/fortinet/preview` | Preview the commands a fix would run |
| POST | `/api/hardening/fortinet/execute` | Apply a single remediation |
| POST | `/api/hardening/fortinet/batch-execute` | Apply multiple remediations |
| POST | `/api/hardening/fortinet/auto-harden-defaults` | Apply default hardening set |
| GET  | `/api/hardening/fortinet/actions` | List hardening actions |

### Example: discover VDOMs

```bash
curl -X POST http://localhost:8000/api/audit/fortinet/vdoms/discover \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "asset_id": 42,
    "ssh_username": "admin",
    "ssh_password": "password",
    "ssh_port": 22
  }'
```

```json
{
  "asset_id": 42,
  "asset_name": "fw-hq-01",
  "target_ip": "192.168.1.1",
  "vdoms": ["root", "VDOM_1", "VDOM_2"]
}
```

### Example: execute audit

```bash
curl -X POST http://localhost:8000/api/audit/fortinet/execute \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "asset_id": 42,
    "ssh_username": "admin",
    "ssh_password": "password",
    "ssh_port": 22,
    "vdom": null,
    "profile": "FULL"
  }'
```

> `vdom: null` audits **every** VDOM on a VDOM-enabled device; pass a name to
> scope the audit to a single VDOM. `ssh_port` may be set if the device does
> not use the default port 22.

A per-check result carries the backing control ID in `check_number` (map it to
the CIS section via [`cis_map.py`](audit/cis_map.py)) and, on VDOM devices, the
originating VDOM in `vdom`:

```json
[
  {
    "id": 1,
    "check_number": "FG-BL-092",
    "check_title": "Pre-Login Banner is set",
    "severity": "Low",
    "level": "L1",
    "vdom": "global",
    "status": "pass",
    "evidence_snippet": "set pre-login-banner enable",
    "checked_at": "2026-06-28T10:01:00Z"
  }
]
```

## Frontend

The audit (`AuditingForm`) and hardening (`HardeningConnectionForm`,
`CredentialsForm`) flows expose, for FortiGate:

- a **manual SSH port** field, and
- a **Detect VDOMs** button that calls the discovery endpoint and lists the
  active VDOMs so the operator can target one or audit all of them.

## Security considerations

1. **Credentials** are never stored — they are used only for the duration of an
   audit/hardening run.
2. **Audit is read-only** — every audit command is a non-modifying
   `show` / `get`.
3. **VDOM isolation** — each VDOM is read in its own context.
4. **Hardening** changes are previewable and can be backed up before they are
   applied.

## Dependencies

- `netmiko` — SSH automation (FortiGate driver)
- PostgreSQL (via SQLAlchemy) — audit sessions and results storage

## Tests

```bash
pytest tests/test_fortinet_rules.py tests/test_fortinet_ssh_scope.py
```

These assert the base catalogue covers the 7.0 document and the 7.4 edition
matches its own document (additions, drops, renumbers, type/level changes), that
every `cis_map` section maps 1:1 to a defined control in both editions, and that
each control is collected in its correct VDOM scope.
