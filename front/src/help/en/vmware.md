# VMware inventory sync

Reads the virtual machines from your vCenters and standalone ESXi hosts and keeps the asset inventory in step with them. Nothing is changed on VMware: every operation is a read.

## What it does

One connection is one vCenter **or** one ESXi host that no vCenter manages — as many of each as you have. Both speak the same vSphere API, so a single sync handles either.

For each virtual machine a sync finds, it decides:

- **Already in the inventory** — the fields VMware owns are refreshed (address, hostname, guest OS, the host it runs on). A name, owner or risk level an operator typed is never overwritten.
- **Not in the inventory** — it waits in the approval queue below, unless the connection is set to add new machines straight away.

A machine is recognised across renames and moves by its **BIOS uuid**, then by MAC address, address and name — in that order.

## Connections

| Field | Meaning |
|---|---|
| Type | vCenter, or an ESXi host that no vCenter manages |
| Address / port | The management address; 443 by default |
| User name | On a vCenter usually `user@domain`, e.g. `svc-ngcorion@vsphere.local` |
| Verify the certificate | Off for the self-signed certificates vCenter and ESXi use; the first certificate seen is remembered and a replacement stops the sync until you accept it |
| Sync every | Minutes; 0 means only by hand |
| Asset type for a virtual machine | What an approved machine becomes; it can be changed while approving |

"Test" signs in and shows the server's version without reading any machine.

## The approval queue

A thousand machines arriving unreviewed would fill the inventory with test and powered-off machines, so each new one waits here. Approve them one at a time or select several and approve together; every refusal (no host, license full) is listed rather than stopping the batch.

The queue shows the **cluster** and **folder** each machine sits in, and can be narrowed to one of either. A folder filter includes its subfolders, so "Production" covers everything under it. The dropdowns offer only the values that are actually in the queue, with how many machines carry each.

An approved machine becomes an asset with the BIOS uuid recorded, and the "runs on" link to its ESXi host is filled in from the sync — that is what Topology draws.

## The license

The asset limit is counted **before** a sync writes anything. When the machines a sync would add do not fit in the license, the sync stops having changed nothing and says how many it would have added. Extend the license with add-on packs, or narrow what the connection reads.

## Take care

> A virtual machine whose ESXi host is not in the inventory cannot become a virtual asset type (those must name their host). Add the host, or turn on "create the ESXi host's asset" and choose a type for it.

## Read more

- [Asset List](/assets/inventory) · [Topology](/topology) · [NOC](/noc/dashboard)
- User guide, section 3 · Training course, lesson 4.4
