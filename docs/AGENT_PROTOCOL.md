# Inventory agent protocol

The contract between an NGCorion installation and the agent on a machine. The
server side is `app/modules/agent/`; the agent is a small static binary that
runs as a service.

Everything here is over HTTPS to the same host and port as the web interface.
The agent only ever **calls out**: nothing listens on the machine, and no
firewall rule towards it is needed.

## 1. Enrolment

The operator creates a token on the Agent page (or `POST /api/agent/tokens`).
It is shown once, expires (24 hours by default) and enrols exactly one machine.

The Linux and Windows installers first post `{"token":"…"}` to
`POST /api/agent/enroll/check`. They expect a `204 No Content` response with
`X-NGCorion-Agent-Setup: 1`. An invalid, expired or used token returns `401`.
The check does not create an agent or spend the token; the enrolment request
still has to validate and spend it.

```
POST /api/agent/enroll
Content-Type: application/json

{
  "token": "…",
  "name": "app-01",
  "hostname": "app-01.corp",
  "os_name": "Ubuntu 22.04.4 LTS",
  "os_family": "linux",
  "kernel": "5.15.0-113-generic",
  "arch": "x86_64",
  "bios_uuid": "4c4c4544-0044-3510-8051-b7c04f4e4e32",
  "mac_addresses": ["00:50:56:aa:bb:cc"],
  "ip_addresses": ["10.20.30.40"],
  "version": "1.0.0"
}
```

`200` returns

```json
{ "agent_uid": "…uuid…", "private_key": "…base64…", "fingerprint": "…sha256 hex…", "asset_id": 123 }
```

`asset_id` is non-null when the server already matched the machine to an asset.

The agent writes `private_key` to a file only its service account can read
(`0600`; on Windows, an ACL for the service account), and never sends it again.
Errors: `401` (token invalid, spent or expired).

## 2. Signing every request

Each request after enrolment carries three headers:

| Header | Value |
|---|---|
| `X-Agent-Id` | `agent_uid` from enrolment |
| `X-Agent-Timestamp` | Unix time in **seconds** |
| `X-Agent-Signature` | base64 of the Ed25519 signature |

The signed message is exactly

```
<timestamp> "\n" <METHOD> "\n" <path> "\n" <hex sha256 of the request body>
```

- `METHOD` is uppercase (`GET`, `POST`).
- `path` is the request path only, without the query string (`/api/agent/report`).
- The body hash is of the **raw bytes sent**, so the agent must sign the same
  bytes it transmits, not a re-serialised object.
- An empty body hashes the empty string.

The server accepts a timestamp within **±300 seconds** of its own clock; a
captured request is worthless after that. Both sides must keep their clocks in
sync (NTP).

Failures: `401` (unknown agent, bad signature, stale timestamp), `403` (agent
revoked).

## 3. Reporting

```
POST /api/agent/report      (signed)
Content-Type: application/json

{
  "version": "1.0.0",
  "hostname": "app-01.corp",
  "os_name": "Ubuntu 22.04.4 LTS",
  "os_family": "linux",
  "kernel": "5.15.0-113-generic",
  "arch": "x86_64",
  "bios_uuid": "4c4c4544-…",
  "mac_addresses": ["00:50:56:aa:bb:cc"],
  "ip_addresses": ["10.20.30.40"],
  "cpu_count": 4,
  "memory_mb": 8192,
  "disk_gb": 100,
  "cpu_percent": 12,
  "memory_percent": 47,
  "disk_percent": 63,
  "uptime_seconds": 864000,
  "ports": [
    { "port": 22, "protocol": "tcp", "service": "ssh", "severity": "medium" },
    { "port": 443, "protocol": "tcp", "service": "https" }
  ]
}
```

`200` returns `{ "asset_id": 123, "linked": true, "ports": 2 }`.

Bodies larger than 256 KiB are refused (`413`); a real report is far smaller.

`ports` is the machine's **listening** ports. The server replaces the
agent-sourced ports of the asset with this list and marks the ones that
disappeared as closed — so send the complete list, not a delta.

## 4. Heartbeat

```
GET /api/agent/ping      (signed, empty body)
```

`200` returns `{ "ok": true, "server_time": "…" }`. Use it to check the key and
the clock without sending a full report.

## 5. Schedule

Report every **5 minutes**, with a small random jitter (a few seconds) so a
thousand agents do not arrive together. The server treats an agent that has not
reported for 15 minutes as *silent*.

On `401` after enrolment, do not retry in a loop: log it and stop reporting
until an operator looks. On network errors, retry with backoff (1, 2, 5, 15
minutes) and keep the last report buffered.

## 6. What the server does with a report

- **Matching:** product uuid, then MAC, then address, then hostname — the same
  order the VMware sync uses.
- **Matched:** address, hostname, operating system and ports are refreshed; the
  name, type, owner, location and risk level an operator set are never touched.
- **Not matched:** the machine stays unlinked and is shown on the Agent page.
  It is added to the inventory automatically only when the operator turned that
  on and the license still has room; otherwise it says so and changes nothing.

## 7. Revoking

Revoking an agent on the Agent page makes its key stop working immediately
(`403`). Deleting it removes the agent row; the asset it was linked to stays.

## 8. What the agent must collect

| Field | Linux | Windows |
|---|---|---|
| `bios_uuid` | `/sys/class/dmi/id/product_uuid` | `Win32_ComputerSystemProduct.UUID` |
| `hostname` | `os.Hostname()` | same |
| `os_name` | `/etc/os-release` `PRETTY_NAME` | `Win32_OperatingSystem.Caption` |
| `kernel` | `uname -r` | `Win32_OperatingSystem.Version` |
| `mac_addresses` | non-loopback interfaces | same |
| `ip_addresses` | same | same |
| `cpu_count` | `runtime.NumCPU()` | `Win32_ComputerSystem.NumberOfLogicalProcessors` |
| `memory_mb` | `/proc/meminfo` `MemTotal` | `Win32_ComputerSystem.TotalPhysicalMemory` |
| `disk_gb` | the root filesystem's total | `Win32_LogicalDisk` C: |
| `cpu_percent` | two `/proc/stat` samples | `Win32_PerfFormattedData_PerfOS_Processor` |
| `ports` | `/proc/net/tcp` + `/proc/net/tcp6` in LISTEN | `GetExtendedTcpTable` |

Read-only: the agent must not change anything on the machine.
