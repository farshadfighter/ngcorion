# ngcorion-agent

The agent that reports one machine's facts to NGCorion: its addresses, the ports
it listens on, and its CPU, memory and disk. The agent runs without an
additional runtime or package on the machine.

It only calls out to the appliance. Nothing listens on the machine, and no
firewall rule towards it is needed.

The wire format is [`docs/AGENT_PROTOCOL.md`](../docs/AGENT_PROTOCOL.md).

## Build

Needs Go 1.22 or later.

```sh
cd agent
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ngcorion-agent .
```

A build for Windows (for a Linux host or CI):

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ngcorion-agent.exe .
```

`make` builds the raw binaries. From the repository root, `scripts/build_agent.sh`
builds the appliance artifacts, including `agent-dist/ngcorion-agent-setup.exe`.
Install NSIS 3+ (`makensis`) in the build environment for this command.

## Install

### Windows (x64)

1. In **Auto Discovery → Agent**, create a one-time registration token and select
   **Download Windows installer**. Run `ngcorion-agent-setup.exe` on the target
   machine and approve the Windows administrator prompt.
2. Enter the appliance HTTPS address reachable from the target (no `/agent` or
   `/api` path) and the token. If the certificate is not trusted by the machine,
   select the trusted public CA certificate in PEM format. The address must match
   the certificate. Setup does not offer a TLS verification bypass.
3. Select **Check & Install**. A failed check installs nothing and does not use
   the token. After a successful check, setup enrolls the machine, stores the
   address, and starts the **NGCorion Inventory Agent** service (`NGCorionAgent`).
   It verifies signed authentication under the service account on the initial
   start. Windows starts the service automatically on future boots, without a
   user signing in; if the appliance is offline at boot, the agent retries.
4. Check for a report in **Auto Discovery → Agent**. Remove the local service and
   identity through **Installed apps**. Revoke the old registration in NGCorion
   as well. If setup failed *after* registration, a fresh token may be needed.

The installer requires a matching or newer NGCorion appliance with the enrollment
check endpoint. It takes no service account password, does not save the token,
and keeps the machine identity in a Windows ACL-protected installation directory.
The raw Windows binary is for command-line use, not the setup download.


For release validation on a Windows VM: confirm that a wrong address, an
untrusted certificate, and a used token each leave setup on the connection page
with no service installed. Install with a valid token, then look for the first
report and confirm `NGCorionAgent` is **Running** and **Automatic** in Services.
Restart the VM without signing in and confirm a newer report arrives. Uninstall
from **Installed apps** and confirm the service and its local files are removed.

### Linux (x64 with systemd 239 or newer)

1. In **Auto Discovery → Agent**, create a one-time registration token and
   select **Download Linux installer**. On the target, run:

   ```sh
   chmod +x ./ngcorion-agent
   sudo ./ngcorion-agent install
   ```

2. Enter the appliance's HTTPS address, without a page or API path. If needed,
   enter the path of a trusted public PEM CA certificate; otherwise press Enter
   to use system trust. Enter the token at the hidden prompt, not in the command.
   If the appliance, certificate, or token check fails, nothing is installed
   and the token is not consumed. This setup has no TLS verification bypass
   and requires an appliance that supports the enrollment check endpoint.
3. Setup stores the address and starts `ngcorion-agent.service`. The service
   runs without root, starts automatically at boot without login, and retries
   if the appliance is temporarily unavailable. Check the first report on the
   Agent page. Local status and logs: `systemctl status ngcorion-agent.service`
   and `journalctl -u ngcorion-agent.service`.
4. To remove an installer-managed service and its local identity, run
   `sudo /opt/ngcorion-agent/ngcorion-agent uninstall` and then revoke its
   registration on the Agent page. If setup failed *after* registration,
   a fresh token may be needed.

An existing unit or installation is not overwritten. For a legacy installation,
retire the old service and registration using their original configuration before
using the new installer with a fresh token. The raw command-line mode below
remains available separately, including on systems without systemd.

For release validation, confirm that a wrong address, an untrusted certificate,
and a used token each leave the target unmodified. Install with a valid token,
confirm that the service is active and enabled and that a report arrives, then
reboot without signing in and confirm a newer report. Also check offline boot,
revocation without a restart loop, and uninstall cleanup.

## Flags and environment (standalone CLI only)

| Flag | Environment | Meaning |
|---|---|---|
| `--server` | `NGCORION_SERVER` | appliance base URL |
| `--token` | `NGCORION_TOKEN` | enrolment token (first run only) |
| `--state` | `NGCORION_STATE` | where the key is kept |
| `--interval` | — | how often to report (default 5m) |
| `--ca` | `NGCORION_CA` | PEM file to trust instead of the system's CAs |
| `--insecure` | `NGCORION_INSECURE=1` | do not verify the server's certificate |
| `--once` | — | report once and exit |
| `--print-config` | — | show the resolved settings |

## What it reads

Linux: `/sys/class/dmi/id/product_uuid`, `/etc/os-release`, `uname(2)`,
`/proc/meminfo`, `/proc/stat`, `/proc/uptime`, `/proc/net/tcp{,6}` and the
interface list.

Windows: the CIM cmdlets (`Win32_OperatingSystem`, `Win32_ComputerSystem`,
`Win32_ComputerSystemProduct`, `Win32_LogicalDisk`,
`Win32_PerfFormattedData_PerfOS_Processor`) and `Get-NetTCPConnection`.

Inventory collection does not modify the inspected settings. Installation
and registration write only the program, its service registration and its own files.

## Behaviour when something goes wrong

- A network failure or a 5xx: retry with backoff (1, 2, 4, 8, 15 minutes) and
  keep going.
- A 401 or 403 (revoked, or the key is not known): stop. An operator has to act;
  hammering the server would not help and the log says so.
- A missing or damaged key file: refuse to start, and say to enrol again.
