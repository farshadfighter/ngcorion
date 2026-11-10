"""
Your map against what the devices report (app/modules/noc/topology_compare.py and the /compare routes
in topology_router.py): a drawn link the devices confirm, other ports, a drawn link nobody reports
(verifiable or not), a reported link nobody drew, an unknown neighbour, ignoring and listing a
difference again, adding a found link to the map, correcting ports, permissions, the audit trail and
the location / zone fields the map groups nodes by.

Needs a migrated PostgreSQL database; every test runs in a transaction that is rolled back.
"""
import importlib
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.database import engine
from app.models import Asset, AssetType, User, UserPermission, UserRole
from app.models.asset_locations import AssetLocation
from app.models.noc import AssetSnmpCredential, AssetSnmpInterface, TopologyDiscoverySource, TopologyNeighbor
from app.models.security_audit_log import AuditLog as SecurityAuditLog
from app.models.topology import TopologyCompareIgnore, TopologyLink
from app.modules.noc import lldp as L
from app.modules.noc import topology_compare as TC
from app.modules.noc import topology_discovery as TD
from app.modules.noc import topology_router as R


@pytest.fixture
def db():
    connection = engine.connect()
    trans = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        trans.rollback()
        connection.close()


@pytest.fixture(autouse=True)
def _drawn_map_only(monkeypatch):
    """The 2.5.0 default: found links are not put on the map by themselves."""
    monkeypatch.setitem(TD.DEFAULTS, "auto_links", False)


_seq = [0]


def _n():
    _seq[0] += 1
    return _seq[0]


def _asset(db, name, ip=None, ports=(), location=None, zone=None):
    t = AssetType(type_name=f"Switch {_n()}", category="network")
    db.add(t)
    db.flush()
    a = Asset(asset_name=name, asset_type_id=t.id, ip_address=ip, location_id=location.id if location else None)
    db.add(a)
    db.flush()
    if zone:                                   # set after the insert: the zone hook keeps only known zones
        db.query(Asset).filter(Asset.id == a.id).update({Asset.asset_role: zone}, synchronize_session=False)
        db.refresh(a)
    for i, port in enumerate(ports, start=1):
        db.add(AssetSnmpInterface(asset_id=a.id, if_index=i, if_name=port[0], if_descr=port[1], if_speed=10**9))
    db.flush()
    return a


def _user(db, role=UserRole.ADMIN, write=None):
    u = User(username=f"tc_{_n()}", hashed_password="x", role=role, is_active=True)
    db.add(u)
    db.flush()
    if write is not None:
        db.add(UserPermission(user_id=u.id, module="topology", can_read=True, can_write=write))
        db.flush()
    return u


def _req():
    return SimpleNamespace(client=SimpleNamespace(host="10.0.0.9"))


def _nb(local, chassis, port, name=None, kind="mac", ip=None, caps=("bridge",)):
    return L.Neighbor(protocol="lldp", local_port=local, local_if_index=None, chassis_id=chassis, chassis_kind=kind,
                      remote_port=port, remote_name=name, remote_mgmt_ip=ip, capabilities=list(caps))


def _rep(*neighbors, chassis=None):
    return L.NeighborReport(neighbors=list(neighbors), local_chassis_id=chassis, lldp=True)


def _site(db):
    """core and dist cabled core Gi1/0/24 <-> dist Gi1/0/1; access cabled to dist Gi1/0/2 but its own
    neighbours are not read; an access point nobody added as an asset hangs off core Gi1/0/1."""
    core = _asset(db, f"core-{_n()}", "10.40.0.1", [("Gi1/0/1", "GigabitEthernet1/0/1"),
                                                     ("Gi1/0/24", "GigabitEthernet1/0/24")])
    dist = _asset(db, f"dist-{_n()}", "10.40.0.2", [("Gi1/0/1", "GigabitEthernet1/0/1"),
                                                     ("Gi1/0/2", "GigabitEthernet1/0/2")])
    access = _asset(db, f"access-{_n()}", "10.40.0.3", [("Gi0/1", "GigabitEthernet0/1")])
    return core, dist, access


def _sweep(db, core, dist, access, now, cable=True, ap=True):
    reports = {
        core.id: _rep(*([_nb("Gi1/0/24", "00:aa:00:00:00:02", "GigabitEthernet1/0/1", dist.asset_name)] if cable else []),
                      *([_nb("Gi1/0/1", "a0:b1:c2:00:00:01", "eth0", "ap-lobby", caps=("wlan_ap",),
                             ip="10.40.9.9")] if ap else []),
                      chassis="00:aa:00:00:00:01"),
        dist.id: _rep(*([_nb("Gi1/0/1", "00:aa:00:00:00:01", "Gi1/0/24", core.asset_name)] if cable else []),
                      _nb("Gi1/0/2", "00:aa:00:00:00:03", "Gi0/1", access.asset_name),
                      chassis="00:aa:00:00:00:02"),
    }
    return TD.record(db, reports, {}, now)


def _draw(db, a, b, a_port=None, b_port=None, status="active"):
    link = TopologyLink(source_asset_id=a.id, destination_asset_id=b.id, source_interface=a_port,
                        destination_interface=b_port, status=status)
    db.add(link)
    db.flush()
    return link


def _mine(result, *assets):
    """The differences between these assets (the test database may hold others)."""
    ids = {a.id for a in assets}
    return [i for i in result["items"] if i["a"] in ids and (i.get("b") is None or i["b"] in ids)]


def _kinds(items):
    return sorted(i["kind"] for i in items)


def test_a_drawing_that_matches_the_cables(db):
    core, dist, access = _site(db)
    t0 = datetime.utcnow().replace(microsecond=0)
    _sweep(db, core, dist, access, t0, ap=False)
    assert not db.query(TopologyLink).filter(TopologyLink.source_asset_id.in_([core.id, dist.id])).all()  # not drawn for you
    _draw(db, dist, core, "GigabitEthernet1/0/1", "Gi1/0/24")          # either end first, ports spelled long
    _draw(db, dist, access)                                            # without ports: the cable is enough
    out = TC.compare(db)
    assert _mine(out, core, dist, access) == []
    ok = [o for o in out["ok"] if {o["a"], o["b"]} <= {core.id, dist.id, access.id}]
    assert len(ok) == 2
    cd = next(o for o in ok if {o["a"], o["b"]} == {core.id, dist.id})
    assert cd["a"] == dist.id and cd["found"] == ["Gi1/0/1", "Gi1/0/24"]        # in the drawn link's order


def test_other_ports_than_drawn(db):
    core, dist, access = _site(db)
    _sweep(db, core, dist, access, datetime.utcnow().replace(microsecond=0), ap=False)
    link = _draw(db, core, dist, "Gi1/0/1", "Gi1/0/1")               # wrong port on core
    _draw(db, dist, access)
    [item] = _mine(TC.compare(db), core, dist, access)
    assert item["kind"] == TC.PORTS and item["key"] == f"ports:{link.id}"
    assert item["drawn"] == ["Gi1/0/1", "Gi1/0/1"] and item["found"] == ["Gi1/0/24", "Gi1/0/1"]
    TC.correct_ports(db, item["key"])
    db.refresh(link)
    assert (link.source_interface, link.destination_interface) == ("Gi1/0/24", "Gi1/0/1")
    assert _mine(TC.compare(db), core, dist, access) == []
    with pytest.raises(LookupError):
        TC.correct_ports(db, item["key"])


def test_a_drawing_that_names_one_port_only(db):
    """A server's NIC is often left out of a drawing: only the ports drawn are compared."""
    core, dist, access = _site(db)
    _sweep(db, core, dist, access, datetime.utcnow().replace(microsecond=0), ap=False)
    _draw(db, core, dist, "GigabitEthernet1/0/24", None)
    wrong = _draw(db, access, dist, None, "Gi1/0/9")                  # the right pair, but not that port
    [item] = _mine(TC.compare(db), core, dist, access)
    assert item["kind"] == TC.PORTS and item["link_id"] == wrong.id and item["found"] == ["Gi0/1", "Gi1/0/2"]


def test_drawn_but_not_reported(db):
    core, dist, access = _site(db)
    t0 = datetime.utcnow().replace(microsecond=0)
    _sweep(db, core, dist, access, t0, cable=False, ap=False)        # the core-dist cable is gone
    gone = _draw(db, core, dist, "Gi1/0/24", "Gi1/0/1")
    _draw(db, dist, access)
    unsure = _draw(db, core, access)                                 # access reports nothing
    planned = _draw(db, access, core, status="planned")              # a plan is not a claim about cables
    out = TC.compare(db)
    items = {i["link_id"]: i for i in _mine(out, core, dist, access)}
    assert set(items) == {gone.id, unsure.id} and planned.id not in items
    assert items[gone.id]["kind"] == TC.DRAWN_ONLY and items[gone.id]["verifiable"] and items[gone.id]["silent"] == []
    assert not items[unsure.id]["verifiable"] and items[unsure.id]["silent"] == [access.id]


def test_reported_but_not_drawn_and_unknown_neighbours(db):
    core, dist, access = _site(db)
    t0 = datetime.utcnow().replace(microsecond=0)
    _sweep(db, core, dist, access, t0)
    items = _mine(TC.compare(db), core, dist, access)
    assert _kinds(items) == [TC.FOUND_ONLY, TC.FOUND_ONLY, TC.UNKNOWN]
    cd = next(i for i in items if i["kind"] == TC.FOUND_ONLY and {i["a"], i["b"]} == {core.id, dist.id})
    assert len(cd["neighbor_ids"]) == 2                                 # both ends' reports make one cable
    ap = next(i for i in items if i["kind"] == TC.UNKNOWN)
    assert ap["a"] == core.id and ap["remote_name"] == "ap-lobby" and ap["remote_mgmt_ip"] == "10.40.9.9"
    assert "wlan_ap" in ap["capabilities"]
    # An older read is history: only each device's latest one counts.
    _sweep(db, core, dist, access, t0 + timedelta(hours=1), ap=False)
    assert _kinds(_mine(TC.compare(db), core, dist, access)) == [TC.FOUND_ONLY, TC.FOUND_ONLY]
    # Add to my map: the found link becomes a drawn one, and the difference is gone.
    link = TC.add_found_link(db, cd["key"], None)
    assert {link.source_asset_id, link.destination_asset_id} == {core.id, dist.id}
    assert {link.source_interface, link.destination_interface} == {"Gi1/0/24", "Gi1/0/1"}
    assert [i["kind"] for i in _mine(TC.compare(db), core, dist, access)] == [TC.FOUND_ONLY]
    with pytest.raises(LookupError):
        TC.add_found_link(db, cd["key"], None)


def test_which_devices_report(db):
    core, dist, access = _site(db)
    _sweep(db, core, dist, access, datetime.utcnow().replace(microsecond=0))
    silent = _asset(db, f"fw-{_n()}", "10.40.0.9")
    db.add(TopologyDiscoverySource(asset_id=access.id, ok=False, lldp=False, cdp=False, error="Timeout " * 60,
                                   last_read_at=datetime.utcnow()))
    db.add(AssetSnmpCredential(asset_id=silent.id, version="v2c", community_encrypted="x"))
    db.flush()
    sources = TC.reporting_assets(db)
    assert sources[core.id]["reports"] and sources[core.id]["reason"] is None
    assert sources[access.id]["reason"] == "read_failed" and len(sources[access.id]["error"]) == 200
    assert sources[silent.id]["reason"] == "not_read_yet"
    cov = TC.compare(db)["coverage"]
    assert {s["asset_id"] for s in cov["silent"]} >= {access.id, silent.id}
    assert core.id not in {s["asset_id"] for s in cov["silent"]}


def test_ignore_and_list_again(db):
    core, dist, access = _site(db)
    _sweep(db, core, dist, access, datetime.utcnow().replace(microsecond=0))
    out = TC.compare(db)
    found = next(i for i in _mine(out, core, dist, access) if i["kind"] == TC.FOUND_ONLY)
    before = out["summary"]
    TC.ignore(db, found["key"], None, "  lab cable  ")
    TC.ignore(db, found["key"], None)                                   # twice is once
    assert db.query(TopologyCompareIgnore).filter_by(key=found["key"]).one().note == "lab cable"
    out = TC.compare(db)
    again = next(i for i in out["items"] if i["key"] == found["key"])
    assert again["ignored"]                                             # still listed, as ignored
    assert out["summary"]["found_only"] == before["found_only"] - 1
    assert out["summary"]["ignored"] == before["ignored"] + 1
    assert TC.unignore(db, found["key"]) is True
    assert not next(i for i in TC.compare(db)["items"] if i["key"] == found["key"])["ignored"]
    assert TC.unignore(db, found["key"]) is False
    with pytest.raises(LookupError):
        TC.ignore(db, "found:0:x|0:y", None)


def test_removed_from_the_map_counts_as_ignored(db):
    """A found link removed from the map earlier (its reports suppressed) is shown as ignored, and
    listing it again lifts the suppression."""
    core, dist, access = _site(db)
    _sweep(db, core, dist, access, datetime.utcnow().replace(microsecond=0))
    rows = db.query(TopologyNeighbor).filter(TopologyNeighbor.asset_id == core.id).all()
    for r in rows:
        r.suppressed = True
    db.flush()
    items = _mine(TC.compare(db), core, dist, access)
    cd = next(i for i in items if i["kind"] == TC.FOUND_ONLY and {i["a"], i["b"]} == {core.id, dist.id})
    ap = next(i for i in items if i["kind"] == TC.UNKNOWN)
    assert cd["ignored"] and ap["ignored"]
    assert TC.unignore(db, cd["key"]) and TC.unignore(db, ap["key"])
    assert not any(r.suppressed for r in db.query(TopologyNeighbor).filter(TopologyNeighbor.asset_id == core.id))


def test_the_api_and_its_audit_trail(db):
    admin = _user(db)
    core, dist, access = _site(db)
    _sweep(db, core, dist, access, datetime.utcnow().replace(microsecond=0))
    out = R.get_compare(current_user=admin, db=db)
    assert out["assets"][core.id] == core.asset_name and out["assets"][dist.id] == dist.asset_name
    cd = next(i for i in _mine(out, core, dist, access) if i["kind"] == TC.FOUND_ONLY and {i["a"], i["b"]} == {core.id, dist.id})
    ap = next(i for i in _mine(out, core, dist, access) if i["kind"] == TC.UNKNOWN)
    R.compare_ignore(R.CompareKey(key=ap["key"], note="guest AP"), request=_req(), current_user=admin, db=db)
    R.compare_unignore(R.CompareKey(key=ap["key"]), request=_req(), current_user=admin, db=db)
    details = [r.detail for r in db.query(SecurityAuditLog).filter(SecurityAuditLog.user_id == admin.id,
                                                                  SecurityAuditLog.action.like("topology.compare.%"))]
    assert f"Map difference ignored (unknown neighbour): {core.asset_name} - ap-lobby" in details
    assert f"Map difference listed again (unknown neighbour): {core.asset_name} - ap-lobby" in details
    with pytest.raises(HTTPException) as gone:
        R.compare_unignore(R.CompareKey(key=ap["key"]), request=_req(), current_user=admin, db=db)
    assert gone.value.status_code == 404
    with pytest.raises(HTTPException) as nothing:
        R.compare_ignore(R.CompareKey(key="drawn:0"), request=_req(), current_user=admin, db=db)
    assert nothing.value.status_code == 404
    added = R.compare_add(R.CompareKey(key=cd["key"]), current_user=admin, db=db)
    assert db.get(TopologyLink, added["link_id"]) is not None
    with pytest.raises(HTTPException) as twice:
        R.compare_add(R.CompareKey(key=cd["key"]), current_user=admin, db=db)
    assert twice.value.status_code == 404


def test_reading_needs_topology_read_and_changing_needs_write():
    paths = {}
    for route in R.router.routes:
        if "/compare" in route.path:
            [dep] = [d.call for d in route.dependant.dependencies if getattr(d.call, "permission", None)]
            paths[route.path] = dep.permission
    assert paths["/api/topology/discovery/compare"] == ("topology", "read")
    for action in ("add", "ports", "ignore", "unignore"):
        assert paths[f"/api/topology/discovery/compare/{action}"] == ("topology", "write"), action


def test_read_only_user_is_refused(db):
    reader = _user(db, UserRole.USER, write=False)
    dep = next(d.call for r in R.router.routes if r.path.endswith("/compare/ignore")
               for d in r.dependant.dependencies if getattr(d.call, "permission", None))
    with pytest.raises(HTTPException) as denied:
        dep(current_user=reader, db=db)
    assert denied.value.status_code == 403


def test_the_map_knows_each_nodes_location_and_zone(db):
    topo = importlib.import_module("app.modules.topology.router")
    admin = _user(db)
    room = AssetLocation(site_name="Tehran HQ", floor="3", room="Server room", user_id=admin.id)
    db.add(room)
    db.flush()
    placed = _asset(db, f"placed-{_n()}", location=room)
    loose = _asset(db, f"loose-{_n()}")
    nodes = {n.id: n for n in topo.get_topology(current_user=admin, db=db).nodes}
    assert (nodes[placed.id].site, nodes[placed.id].floor, nodes[placed.id].room) == ("Tehran HQ", "3", "Server room")
    assert nodes[loose.id].site is None and nodes[loose.id].zone is None


def test_unknown_neighbours_carry_what_add_as_asset_needs(db):
    admin = _user(db)
    core, dist, access = _site(db)
    _sweep(db, core, dist, access, datetime.utcnow().replace(microsecond=0))
    [ap] = [i for i in _mine(R.get_compare(current_user=admin, db=db), core, dist, access) if i["kind"] == TC.UNKNOWN]
    assert ap["guess_icon"] == "wireless" and ap["chassis_id"] == "a0:b1:c2:00:00:01" and ap["chassis_kind"] == "mac"


def test_auto_arrange_saves_every_place_at_once(db):
    from app.models.topology import TopologyNodePosition
    from app.modules.topology.schemas import TopologyNodePositions
    topo = importlib.import_module("app.modules.topology.router")
    admin = _user(db)
    core, dist, access = _site(db)
    db.add(TopologyNodePosition(asset_id=core.id, pos_x=1, pos_y=1))
    db.flush()
    body = TopologyNodePositions(positions=[{"asset_id": core.id, "pos_x": 100, "pos_y": 0},
                                            {"asset_id": dist.id, "pos_x": 40.5, "pos_y": 150},
                                            {"asset_id": 987654321, "pos_x": 0, "pos_y": 0}])      # gone: skipped
    topo.save_node_positions(body, current_user=admin, db=db)
    got = {p.asset_id: (p.pos_x, p.pos_y) for p in db.query(TopologyNodePosition).filter(
        TopologyNodePosition.asset_id.in_([core.id, dist.id, 987654321]))}
    assert got == {core.id: (100, 0), dist.id: (40.5, 150)}
    route = next(r for r in topo.router.routes if r.path == "/api/topology/nodes/positions")
    [dep] = [d.call for d in route.dependant.dependencies if getattr(d.call, "permission", None)]
    assert dep.permission == ("topology", "write")
    with pytest.raises(ValueError):
        TopologyNodePositions(positions=[{"asset_id": 1, "pos_x": 0, "pos_y": 0}] * 5001)
    for bad in (float("nan"), float("inf"), 1e9):          # would break the graph's JSON, or nobody could find it
        with pytest.raises(ValueError):
            TopologyNodePositions(positions=[{"asset_id": core.id, "pos_x": bad, "pos_y": 0}])
