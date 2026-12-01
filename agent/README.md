# ngcorion-agent

The agent that reports one machine's facts to NGCorion: its addresses, the ports
it listens on, and its CPU, memory and disk. One static binary, no dependencies,
no runtime to install.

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

`make` does all of these: see the `Makefile`.

## Install

You do not need Go to install the agent. Every NGCorion appliance carries a
built copy and hands it out from its Agent page (`GET /api/agent/download/linux`
or `/windows`), and each release attaches both binaries. **Build** below is for
working on the agent itself.

1. On the Agent page in NGCorion, create an enrolment token and copy it, then
   download the binary for the machine's platform from the same page.
2. Run the agent once with the token:

   ```sh
   sudo ./ngcorion-agent --server https://ngcorion.local --token '<token>'
   ```

   It enrols, writes its key to `/root/.config/ngcorion-agent/state.json`
   (owner-only) and starts reporting. A machine enrols once; from then on the
   key is the credential.

3. Install it as a service so it survives a reboot:

   ```sh
   sudo install -m 0755 ngcorion-agent /usr/local/bin/ngcorion-agent
   sudo install -m 0644 ngcorion-agent.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now ngcorion-agent
   ```

   Edit `NGCORION_SERVER` in the unit file first. If the appliance uses its
   self-signed certificate, either copy that certificate to the machine and set
   `NGCORION_CA=/etc/ngcorion/ngcorion.local.crt`, or set
   `NGCORION_INSECURE=1` to skip verification (the connection is still
   encrypted; this only skips proving who the server is).

On Windows, run the same binary with the same arguments from an elevated
prompt, then register it with the service manager:

```powershell
New-Service -Name ngcorion-agent -BinaryPathName '"C:\Program Files\ngcorion\ngcorion-agent.exe" --server https://ngcorion.local' -StartupType Automatic
Start-Service ngcorion-agent
```

Run it once by hand with `--token` first: the service account must be the one
that owns the key file.

## Flags and environment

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

Nothing is written to the machine and nothing is changed on it.

## Behaviour when something goes wrong

- A network failure or a 5xx: retry with backoff (1, 2, 4, 8, 15 minutes) and
  keep going.
- A 401 or 403 (revoked, or the key is not known): stop. An operator has to act;
  hammering the server would not help and the log says so.
- A missing or damaged key file: refuse to start, and say to enrol again.
