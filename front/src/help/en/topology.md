# Topology

A map of the real assets and the links between them, with port, speed and VLAN, in three views: the map you draw, what the devices themselves report over LLDP/CDP, and the two compared. The NOC shows the live state of this same map.

## The three views

- **"Your map":** what you draw (by hand, or added from what the devices report). Drag devices to move them (the layout is saved). To draw a link, drag from one device's port to another's. Click a link for its "Link details". [Architecture validation](/architecture-validation) checks this map.
- **"Discovered":** only what the devices report, arranged in layers by itself (external networks and firewalls on top) with the port at both ends of each link. Nobody draws it and dragging in it is not saved. A device not in the asset list is drawn hollow and dashed.
- **"Compare":** both on top of each other, with the differences listed beside the map. Click a difference to pick it out and zoom to it.

## Reading the comparison

| Colour | Meaning | What to do |
|---|---|---|
| Green | Matches: drawn, and the devices report it | — |
| Red | The same two devices, but another port | "Correct the ports on my map" |
| Orange dashed | Only on your map; both devices report their neighbours, so the cable is unplugged or moved | "Remove from my map" |
| Orange dotted | Cannot be checked: one end does not report its neighbours | "SNMP credential for …" |
| Blue | Only discovered: the devices report it, it is not on your map | "Add to my map" |
| Grey dotted | A device not in the asset list (a phone, an access point …) | "Add as asset" |

An orange frame around a device means it does not report its neighbours. Any difference can be ignored: it stays under "Ignored" and "List again" brings it back. "Discovery coverage" shows which devices report and why the others do not (not read yet, could not be read, LLDP/CDP off, no SNMP credential).

## Map tools

- **"Boxes":** one box around the devices of each location (site and floor from the asset list) or network zone.
- **"Auto-arrange":** lays every device out in layers; where you placed them is replaced (it asks first). A device never dragged takes such a place by itself.
- **"Read now":** reads the devices' neighbour tables at once (otherwise every 60 minutes).
- **"Export":** the current view as an SVG or PNG picture, or a draw.io file to edit in diagrams.net.

## External networks

The Internet, MPLS, a WAN or leased line, SD-WAN, an LTE/4G backup, a public cloud (AWS, Azure …) or a partner's network: on "Your map" → "Add external network" → kind, name (e.g. "MPLS - TCI"), provider. It is drawn as a cloud; to connect a device, drag from the device's port to it. An external network is not an asset: it is not counted in the inventory or the license.

## Setting up discovery

1. Turn on LLDP on the devices (Cisco: `lldp run`; CDP is on by default. FortiGate: `set lldp-transmission enable` on the ports).
2. The devices need an SNMP credential ([Hosts](/noc/hosts)).
3. "Read now". The "Neighbours (LLDP/CDP)" tab lists every report row by row.

## Take care

> Reported links are no longer put on your map by themselves; add them in "Compare" one by one or with "Add all … discovered links" (the old behaviour: Neighbours → Settings). Links you drew by hand are never changed automatically. Servers usually send no LLDP, so their links stay "cannot be checked".

## Read more

- User guide, sections 16 and 16.1 · Training course, lesson 12.4
