"""
The network as drawn and as found (Topology > Map: "Your map", "Discovered", "Compare").

"Your map" is what the organisation draws (TopologyLink rows: by hand, or added from a neighbour).
"Discovered" is only what the devices themselves report in their LLDP and CDP neighbour tables
(TopologyNeighbor, read by app/modules/noc/topology_discovery.py): nobody draws it. Comparing the
two shows where a drawing is wrong or out of date:

  * ok            drawn and reported (same two assets; same ports when the drawing names ports)
  * ports         the same two assets, but the drawing names other ports than the devices report
  * drawn_only    drawn, not reported although both ends report their neighbours (the cable is gone
                  or moved), or "unverifiable" when an end does not report (no SNMP credential,
                  LLDP/CDP off, or a server that sends no LLDP)
  * found_only    reported, not drawn
  * unknown       a neighbour that is not in the asset list (a phone, an access point, ...)

A difference can be resolved (add the found link to the map, correct the ports, remove the drawn
link) or ignored (TopologyCompareIgnore); an ignored difference stays listed as ignored.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from app.models.noc import AssetSnmpCredential, TopologyDiscoverySource, TopologyNeighbor
from app.models.topology import TopologyCompareIgnore, TopologyLink
from app.modules.noc import topology_discovery as td

OK, PORTS, DRAWN_ONLY, FOUND_ONLY, UNKNOWN = "ok", "ports", "drawn_only", "found_only", "unknown"


@dataclass
class FoundLink:
    """One cable the devices report (both sides' reports make one)."""
    a: int
    a_port: Optional[str]
    b: int
    b_port: Optional[str]
    protocol: str
    last_seen_at: datetime
    neighbor_ids: List[int] = field(default_factory=list)

    @property
    def key(self) -> str:
        ends = sorted([(self.a, td.port_key(self.a_port) or ""), (self.b, td.port_key(self.b_port) or "")])
        return "found:" + "|".join(f"{asset}:{port}" for asset, port in ends)


def _current_rows(db: Session) -> List[TopologyNeighbor]:
    """The neighbour reports of each device's latest successful read (older ones are history)."""
    rows = db.query(TopologyNeighbor).all()
    latest: Dict[int, datetime] = {}
    for r in rows:
        if r.last_seen_at and (r.asset_id not in latest or r.last_seen_at > latest[r.asset_id]):
            latest[r.asset_id] = r.last_seen_at
    return [r for r in rows if r.last_seen_at == latest.get(r.asset_id)]


def found_links(db: Session, rows: Optional[List[TopologyNeighbor]] = None) -> List[FoundLink]:
    """Every cable between two assets the devices report now."""
    rows = [r for r in (rows if rows is not None else _current_rows(db)) if r.matched_asset_id]
    ports = td._ports(db, {r.asset_id for r in rows} | {r.matched_asset_id for r in rows})
    groups: Dict[frozenset, FoundLink] = {}
    for r in rows:
        local, _, remote, _ = td._ends(r, ports)
        key = td._pair_key(r.asset_id, local, r.matched_asset_id, remote)
        link = groups.get(key)
        if link is None:
            link = groups[key] = FoundLink(r.asset_id, local, r.matched_asset_id, remote, r.protocol, r.last_seen_at)
        link.neighbor_ids.append(r.id)
        link.last_seen_at = max(link.last_seen_at, r.last_seen_at)
    return list(groups.values())


def reporting_assets(db: Session) -> Dict[int, Dict]:
    """Assets NOC reads neighbours from, with whether they report now and why not."""
    out = {}
    with_credential = {c.asset_id for c in db.query(AssetSnmpCredential.asset_id)}
    for s in db.query(TopologyDiscoverySource):
        reports = bool(s.ok and (s.lldp or s.cdp))
        reason = None
        if not s.ok:
            reason = "read_failed"
        elif not (s.lldp or s.cdp):
            reason = "no_lldp"
        out[s.asset_id] = {"reports": reports, "reason": reason, "error": (s.error or "")[:200] if not s.ok else None,
                           "last_read_at": s.last_read_at, "neighbors": s.neighbors}
    for asset_id in with_credential - set(out):
        out[asset_id] = {"reports": False, "reason": "not_read_yet", "error": None, "last_read_at": None,
                         "neighbors": 0}
    return out


def _ignored(db: Session) -> Set[str]:
    return {i.key for i in db.query(TopologyCompareIgnore.key)}


def compare(db: Session) -> Dict:
    """Your map against what the devices report: every difference, the summary and the coverage."""
    rows = _current_rows(db)
    found = found_links(db, rows)
    sources = reporting_assets(db)
    reporting = {a for a, s in sources.items() if s["reports"]}
    ignored = _ignored(db)
    drawn = [lk for lk in db.query(TopologyLink).all() if lk.status != "planned"]

    by_exact: Dict[frozenset, FoundLink] = {td._pair_key(f.a, f.a_port, f.b, f.b_port): f for f in found}
    by_pair: Dict[frozenset, List[FoundLink]] = defaultdict(list)
    for f in found:
        by_pair[frozenset({f.a, f.b})].append(f)

    used: Set[int] = set()                   # id() of found links already matched
    items: List[Dict] = []
    matched_pairs: List[Tuple[TopologyLink, FoundLink]] = []
    rest: List[TopologyLink] = []
    for link in drawn:
        f = by_exact.get(td._link_key(link))
        if f is not None and id(f) not in used:
            used.add(id(f))
            matched_pairs.append((link, f))
        else:
            rest.append(link)
    for link in rest:
        spare = [f for f in by_pair.get(frozenset({link.source_asset_id, link.destination_asset_id}), [])
                 if id(f) not in used]
        if spare:
            f = next((x for x in spare if _named_ports_agree(link, x)), spare[0])
            used.add(id(f))
            if _named_ports_agree(link, f):
                matched_pairs.append((link, f))          # the ports the drawing names (if any) are the reported ones
            else:
                key = f"ports:{link.id}"
                items.append({"key": key, "kind": PORTS, "link_id": link.id, "a": link.source_asset_id,
                              "b": link.destination_asset_id, "drawn": [link.source_interface, link.destination_interface],
                              "found": _ports_as_drawn(link, f), "protocol": f.protocol,
                              "neighbor_ids": f.neighbor_ids, "ignored": key in ignored})
            continue
        both_report = link.source_asset_id in reporting and link.destination_asset_id in reporting
        key = f"drawn:{link.id}"
        items.append({"key": key, "kind": DRAWN_ONLY, "link_id": link.id, "a": link.source_asset_id,
                      "b": link.destination_asset_id, "drawn": [link.source_interface, link.destination_interface],
                      "verifiable": both_report,
                      "silent": [x for x in (link.source_asset_id, link.destination_asset_id) if x not in reporting],
                      "ignored": key in ignored})
    for f in found:
        if id(f) in used:
            continue
        suppressed = any(r.suppressed for r in rows if r.id in f.neighbor_ids)
        items.append({"key": f.key, "kind": FOUND_ONLY, "a": f.a, "b": f.b, "found": [f.a_port, f.b_port],
                      "protocol": f.protocol, "neighbor_ids": f.neighbor_ids, "last_seen_at": f.last_seen_at,
                      "ignored": f.key in ignored or suppressed})
    for r in rows:
        if r.matched_asset_id:
            continue
        key = f"unknown:{r.asset_id}:{r.ident}"
        items.append({"key": key, "kind": UNKNOWN, "a": r.asset_id, "neighbor_id": r.id, "local_port": r.local_port,
                      "remote_name": r.remote_name, "remote_port": r.remote_port or r.remote_port_desc,
                      "remote_mgmt_ip": r.remote_mgmt_ip, "remote_description": r.remote_description,
                      "capabilities": r.capabilities or [], "protocol": r.protocol,
                      "ignored": key in ignored or r.suppressed})

    ok = [{"link_id": link.id, "a": link.source_asset_id, "b": link.destination_asset_id,
           "found": _ports_as_drawn(link, f), "protocol": f.protocol} for link, f in matched_pairs]
    open_items = [i for i in items if not i["ignored"]]
    summary = {
        "ok": len(ok),
        "ports": sum(1 for i in open_items if i["kind"] == PORTS),
        "drawn_only": sum(1 for i in open_items if i["kind"] == DRAWN_ONLY and i["verifiable"]),
        "unverifiable": sum(1 for i in open_items if i["kind"] == DRAWN_ONLY and not i["verifiable"]),
        "found_only": sum(1 for i in open_items if i["kind"] == FOUND_ONLY),
        "unknown": sum(1 for i in open_items if i["kind"] == UNKNOWN),
        "ignored": len(items) - len(open_items),
        "drawn_links": len(drawn), "found_links": len(found),
    }
    last_read = max((s["last_read_at"] for s in sources.values() if s["last_read_at"]), default=None)
    coverage = {"sources": len(sources), "reporting": len(reporting), "last_read_at": last_read,
                "silent": [{"asset_id": a, **{k: v for k, v in s.items() if k in ("reason", "error", "last_read_at")}}
                           for a, s in sorted(sources.items()) if not s["reports"]]}
    return {"summary": summary, "coverage": coverage, "ok": ok, "items": items,
            "found": [{"key": f.key, "a": f.a, "b": f.b, "ports": [f.a_port, f.b_port], "protocol": f.protocol}
                      for f in found]}


def _ports_as_drawn(link: TopologyLink, f: FoundLink) -> List[Optional[str]]:
    """The found ports in the order of the drawn link's ends."""
    return [f.a_port, f.b_port] if f.a == link.source_asset_id else [f.b_port, f.a_port]


def _named_ports_agree(link: TopologyLink, f: FoundLink) -> bool:
    """A drawing may name the port at one end only (a server's NIC is often left out): only the ports
    it names are compared."""
    found = _ports_as_drawn(link, f)
    return all(td.port_key(drawn) == td.port_key(seen)
               for drawn, seen in zip((link.source_interface, link.destination_interface), found) if drawn)


def find_item(db: Session, key: str) -> Optional[Dict]:
    return next((i for i in compare(db)["items"] if i["key"] == key), None)


def add_found_link(db: Session, key: str, user_id: Optional[int]) -> TopologyLink:
    """"Add to my map": the found link becomes part of the drawn map."""
    item = find_item(db, key)
    if item is None or item["kind"] != FOUND_ONLY:
        raise LookupError("This found link is no longer reported")
    row = db.get(TopologyNeighbor, item["neighbor_ids"][0])
    return td.link_from_neighbor(db, row, user_id)


def correct_ports(db: Session, key: str) -> TopologyLink:
    """"Correct the ports": the drawn link takes the ports the devices report."""
    item = find_item(db, key)
    if item is None or item["kind"] != PORTS:
        raise LookupError("The ports of this link no longer differ")
    link = db.get(TopologyLink, item["link_id"])
    a_port, b_port = item["found"]
    link.source_interface = a_port[:td.PORT_LEN] if a_port else None
    link.destination_interface = b_port[:td.PORT_LEN] if b_port else None
    link.last_seen_at, link.missing_since = datetime.utcnow(), None
    db.commit()
    return link


def ignore(db: Session, key: str, user_id: Optional[int], note: Optional[str] = None) -> None:
    if find_item(db, key) is None:
        raise LookupError("No such difference")
    if db.query(TopologyCompareIgnore).filter(TopologyCompareIgnore.key == key).first() is None:
        db.add(TopologyCompareIgnore(key=key, created_by=user_id, note=(note or "").strip()[:500] or None))
        db.commit()


def unignore(db: Session, key: str) -> bool:
    """Show an ignored difference again; a found link or neighbour removed from the map before
    (its reports suppressed) counts as ignored too and is brought back."""
    n = db.query(TopologyCompareIgnore).filter(TopologyCompareIgnore.key == key).delete()
    item = find_item(db, key)
    ids = (item or {}).get("neighbor_ids") or ([item["neighbor_id"]] if item and item.get("neighbor_id") else [])
    if ids:
        n += db.query(TopologyNeighbor).filter(TopologyNeighbor.id.in_(ids), TopologyNeighbor.suppressed.is_(True)) \
            .update({TopologyNeighbor.suppressed: False}, synchronize_session=False)
    db.commit()
    return bool(n)
