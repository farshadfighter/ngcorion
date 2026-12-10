# Inventory agent

A small program on each machine that reports what the machine is from the inside: its addresses, the ports it listens on, and its CPU, memory and disk. The inventory then stays current without anyone typing it in.

## How a machine enrols

**Create a token in Auto Discovery → Agent.** It is shown once and enrolls one machine (expires after 24 hours by default).

### Windows

1. Select **Download Windows installer** and run it on the target machine. Approve the Windows administrator prompt to install a service.
2. Enter the NGCorion HTTPS address reachable from that machine (without `/agent` or `/api`) and your one-time token. If Windows does not trust the appliance certificate, select the trusted public CA certificate as a PEM file. The address must match the certificate.
3. Select **Check & Install**. A failed check installs nothing and leaves the token unused. After validation, setup starts the **NGCorion Inventory Agent** service. It starts automatically when Windows boots, without anyone signing in.
4. Look for its first report on this page. To remove the local agent, use **Installed apps** in Windows; also revoke its registration in NGCorion.

### Linux

On a 64-bit x86 Linux machine with systemd 239 or newer, select **Download Linux installer** and run:

```sh
chmod +x ./ngcorion-agent
sudo ./ngcorion-agent install
```

Enter the appliance HTTPS address, an optional trusted public CA PEM path, and the token at the hidden prompt. Setup checks the connection and token before installing. The service runs without root, starts automatically after a reboot without login, and reports to NGCorion without opening an inbound port. To remove it locally, run `sudo /opt/ngcorion-agent/ngcorion-agent uninstall` and revoke the registration in NGCorion.

## What a report changes

The machine is matched to an asset in the same order the VMware sync uses: its **product uuid** first, then MAC address, then address, then hostname.

- **Matched:** the fields the machine itself knows are refreshed — address, hostname, operating system, and its listening ports. The name, type, owner, location and risk an operator set stay as they are.
- **Not matched:** it is listed here as "Not in the inventory". Link it to an asset by its id, or turn on "add it automatically" below.

Ports the agent reports replace the agent-sourced ports of that asset. A port a scan found is left alone, and a port the machine stops listening on is marked closed rather than deleted.

## Security

Each agent holds its own key, and every request it makes is signed with it. A signature is only good for the request it was made for, and only for five minutes — a captured request cannot be replayed. Revoking an agent makes its key stop working immediately; its asset stays in the inventory.

## The license

An agent-discovered machine that is not in the inventory is only added when the license still has room. At the limit it stays unlinked and says so here, instead of failing halfway.

## Take care

> An agent that has not reported for fifteen minutes is shown as "Silent". That usually means the machine is off, the agent service stopped, or it can no longer reach NGCorion.

## Read more

- [Auto Discovery](/assets/discovery) · [Asset List](/assets/inventory)
- User guide, section 3 · Training course, lesson 4.5
