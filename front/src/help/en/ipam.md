# IP address register

Which networks you have and what sits in them. It is a record for looking things up: NGCorion reads the addresses the rest of the product already collects and never hands one out.

## What it answers

Add your ranges on this page — as many as you have, one row each. From then on:

- **Which network does an address belong to?** The most specific one, so a /24 inside a /16 is the answer for its addresses.
- **What is inside a network?** The assets holding an address there, and the addresses reserved for something that is not an asset.
- **What does not add up?** An address on two assets, an address no network covers, an address that is not an address at all.

## The four numbers

| Number | Meaning |
|---|---|
| In the inventory | An asset holds it |
| Reserved | Something outside the inventory holds it — a gateway, a printer, a camera |
| In the DHCP pool | Inside the network's DHCP range: how much of it is in use is not known here |
| Not in the inventory | Nothing on this page speaks for it |

> "Not in the inventory" is not "free". NGCorion cannot see a DHCP server's leases or what was plugged in this morning, so it never claims an address is unused.

## Taking care of what does not add up

Each finding names the assets or the networks involved, so it can be settled at the source: correct the asset's address, add the missing network, or remove the old reservation.

## Read more

- [Topology](/topology) · [Asset List](/assets/inventory)
- User guide, section 3 · Training course, lesson 4.6
