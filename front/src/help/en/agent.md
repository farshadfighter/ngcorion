# Inventory agent

A small program on each machine that reports what the machine is from the inside: its addresses, the ports it listens on, and its CPU, memory and disk. The inventory then stays current without anyone typing it in.

## How a machine enrols

1. **Create a token** on this page. It is shown once — copy it and give it to whoever installs the agent.
2. **Download the agent program** from this page (Linux or Windows) and run it once with that token:
   `sudo ./ngcorion-agent --server https://<appliance address> --token '<token>'`
   It enrols, writes its key to `/root/.config/ngcorion-agent/state.json` and starts reporting.
3. **It appears here.** From then on it reports on its own schedule; nothing has to be opened on the machine or on the firewall towards it.

A token can enrol one machine, and it expires (24 hours by default).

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
