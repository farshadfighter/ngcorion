/**
 * Topology page. Map, in three views (?view=):
 *   mine     your map: drawn by hand (or added from what the devices report), link editing, the checks
 *            (isolated nodes, single points of failure); Architecture Validation reads this one
 *   found    only what the devices report over LLDP/CDP, arranged in layers by itself
 *   compare  both on top of each other, every difference listed with what to do about it
 * Boxes group the devices by location or zone; Auto-arrange lays the map out in layers; the view
 * exports as SVG, PNG or draw.io. And Neighbours (?tab=neighbors): every neighbour the devices
 * report, row by row. ?link=ID opens a link (the "Network link lost" alert).
 * External networks (the Internet, MPLS, a WAN, SD-WAN, LTE, a public cloud, a partner) are drawn on the
 * map too - not assets, so not inventory or licensed - and Architecture Validation reads them.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { useDispatch, useSelector } from "react-redux";
import { Link, useSearchParams } from "react-router-dom";
import {
    fetchTopology,
    createTopologyLink,
    updateTopologyLink,
    deleteTopologyLink,
    saveNodePosition,
    validateTopology,
    clearMessages,
    createCloud,
    updateCloud,
    deleteCloud,
    createCloudLink,
    updateCloudLink,
    deleteCloudLink,
} from "../../store/topologySlice.jsx";
import { iconLabel } from "../shared/assetIcons.js";
import { TopologyCanvas } from "./TopologyCanvas.jsx";
import { AddAssetDrawer, TopologyNeighbors } from "./TopologyNeighbors.jsx";
import { ComparePanel } from "./TopologyCompare.jsx";
import api from "../../config/api.js";
import { usePermission } from "../../hooks/usePermission";
import { errorText } from "../AssetGroups/groupFormat.js";
import { VIEWS, buildView, toDrawio, toSvg } from "../../utils/topologyGraph.js";
import "../../assets/Topology.css";
import { currentLanguage, n, t as tr } from "../../i18n";
import { tv } from "../../i18n/backendText";
import { formatDateTime, formatWhen } from "../../utils/dates.js";

const LINK_TYPES = ["ethernet", "fiber", "wireless", "logical"];
const LINK_STATUSES = ["active", "planned", "down"];
const STATUS_LABEL = { active: tr("Active"), planned: tr("Planned"), down: tr("Down") };
// app/models/topology.py CLOUD_KINDS
const CLOUD_KINDS = ["internet", "mpls", "wan", "sdwan", "lte", "public_cloud", "partner"];
const NEW_CLOUD = { kind: "internet", label: "", provider: "", notes: "" };

const SEVERITY_CLASS = { low: "topo-badge-low", medium: "topo-badge-medium", high: "topo-badge-high" };
const ORIGIN = { lldp: "LLDP", cdp: "CDP" };

const VIEW_LABEL = { mine: tr("Your map"), found: tr("Discovered"), compare: tr("Compare") };
const VIEW_EXPLAIN = {
    mine: tr("Your map: what you draw (by hand, or added from what the devices report). Architecture Validation checks this map."),
    found: tr("Discovered: only what the devices report over LLDP and CDP, arranged in layers by itself, with the port at both ends of each link. Nobody draws it; it changes with every read."),
    compare: tr("Compare: both on top of each other. Green matches; orange dashed is only on your map; blue only the devices report; red has other ports; grey dotted is a device not in the asset list. Settle each difference with one button, or ignore it."),
};
const LEGEND = {
    mine: [["drawn", tr("Link")], ["external", tr("To an external network")], ["planned", tr("Planned, or a hosted VM")],
        ["missing", tr("Found by LLDP/CDP, no longer reported")]],
    found: [["found", tr("Reported link")], ["ghost", tr("Device not in the asset list")]],
    compare: [["ok", tr("Matches")], ["drawn_only", tr("Only on your map")], ["unverifiable", tr("Cannot be checked")],
        ["found_only", tr("Only discovered")], ["ports", tr("Other ports")], ["ghost", tr("Device not in the asset list")]],
};
const GROUP_KEY = "ngc.topology.groupBy";
const readGroupBy = () => { try { return localStorage.getItem(GROUP_KEY) ?? "site"; } catch { return "site"; } };

function download(name, blob) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function svgToPng(svg) {
    return new Promise((resolve, reject) => {
        const img = new Image();
        const url = URL.createObjectURL(new Blob([svg], { type: "image/svg+xml;charset=utf-8" }));
        img.onload = () => {
            const scale = Math.min(2, 16000 / Math.max(img.width, img.height));
            const canvas = document.createElement("canvas");
            canvas.width = Math.ceil(img.width * scale);
            canvas.height = Math.ceil(img.height * scale);
            const ctx = canvas.getContext("2d");
            ctx.scale(scale, scale);
            ctx.drawImage(img, 0, 0);
            URL.revokeObjectURL(url);
            canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("png"))), "image/png");
        };
        img.onerror = () => { URL.revokeObjectURL(url); reject(new Error("svg")); };
        img.src = url;
    });
}

export const TopologyDashboard = () => {
    const dispatch = useDispatch();
    const { nodes, links, clouds, cloudLinks, isLoading, isMutating, error, successMessage, validation } =
        useSelector((state) => state.topology);

    const [selectedLink, setSelectedLinkState] = useState(null);
    const [selectedCloud, setSelectedCloud] = useState(null);          // a cloud's form; no id: a new one
    const [selectedCloudLink, setSelectedCloudLink] = useState(null);
    const [showValidation, setShowValidation] = useState(false);
    // one panel at a time
    const setSelectedLink = (link) => {
        setSelectedLinkState(link);
        if (link) { setSelectedCloud(null); setSelectedCloudLink(null); }
    };
    const openCloud = (cloud) => {
        setSelectedCloud(cloud);
        setSelectedLinkState(null);
        setSelectedCloudLink(null);
    };
    const openCloudLink = (cl) => {
        setSelectedCloudLink(cl);
        setSelectedLinkState(null);
        setSelectedCloud(null);
    };
    const [search, setSearch] = useSearchParams();
    const tab = search.get("tab") === "neighbors" ? "neighbors" : "map";
    // The register is behind its own permission: a network engineer may read it
    // without being allowed to draw the map.
    const canSeeIpam = usePermission("ipam", "read");
    const view = VIEWS.includes(search.get("view")) ? search.get("view") : "mine";
    const focusLink = Number(search.get("link")) || null;
    const canWrite = usePermission("topology", "write");

    const [compare, setCompare] = useState(null);
    const [compareError, setCompareError] = useState(null);
    const [busy, setBusy] = useState(false);
    const [notice, setNotice] = useState(null);           // { ok, text }
    const [selectedKey, setSelectedKey] = useState(null);
    const [arrangeSeq, setArrangeSeq] = useState(0);
    const [groupBy, setGroupByState] = useState(readGroupBy);
    const [addAsset, setAddAsset] = useState(null);       // an unknown neighbour being added as an asset
    const exportRef = useRef(null);
    const setGroupBy = (value) => {
        setGroupByState(value);
        try { localStorage.setItem(GROUP_KEY, value); } catch { /* the choice is only not remembered */ }
    };

    const loadCompare = useCallback(() => api.get("/api/topology/discovery/compare")
        .then(({ data }) => { setCompare(data); setCompareError(null); })
        .catch((e) => setCompareError(errorText(e, tr("Could not compare the map with what the devices report")))), []);

    useEffect(() => {
        if (tab === "map") {
            dispatch(fetchTopology());
            loadCompare();
        }
    }, [dispatch, tab, loadCompare]);

    useEffect(() => {
        if (!notice) return;
        const timer = setTimeout(() => setNotice(null), 5000);
        return () => clearTimeout(timer);
    }, [notice]);

    // Open the link the URL names (an alert, "Show on map" in Neighbours) once the graph is loaded.
    const [focused, setFocused] = useState(null);
    if (focusLink && focused !== focusLink && links.length) {
        const hit = links.find((l) => l.id === focusLink);
        if (hit) {
            setFocused(focusLink);
            setSelectedLink(hit);
        }
    }

    const go = (name, linkId, nextView) => {
        const p = new URLSearchParams();
        if (name === "neighbors") p.set("tab", "neighbors");
        const v = nextView || (linkId ? "mine" : view);
        if (name === "map" && v !== "mine") p.set("view", v);
        if (linkId) p.set("link", String(linkId));
        setFocused(null);
        setSelectedKey(null);
        setSearch(p, { replace: !linkId });
    };
    const setView = (v) => {
        if (v !== "mine") { setSelectedLink(null); setSelectedCloud(null); setSelectedCloudLink(null); setShowValidation(false); }
        go("map", null, v);
    };

    const model = buildView(view, { nodes, links, clouds, cloudLinks }, compare);

    const refreshAll = () => Promise.all([loadCompare(), dispatch(fetchTopology())]);

    const act = async (action, item) => {
        setBusy(true);
        try {
            if (action === "remove") {
                const res = await dispatch(deleteTopologyLink(item.link_id));
                if (res.error) throw new Error(res.payload);
                setNotice({ ok: true, text: tr("Removed from your map.") });
            } else {
                await api.post(`/api/topology/discovery/compare/${action}`, { key: item.key });
                setNotice({ ok: true, text: {
                    add: tr("Added to your map."), ports: tr("The ports on your map are corrected."),
                    ignore: tr("Ignored: it stays listed under Ignored."), unignore: tr("Listed again."),
                }[action] });
            }
            if (selectedKey === item.key) setSelectedKey(null);
            await refreshAll();
        } catch (e) {
            setNotice({ ok: false, text: e?.response ? errorText(e, tr("The request failed")) : (e?.message || tr("The request failed")) });
            loadCompare();
        } finally {
            setBusy(false);
        }
    };

    const addAll = async () => {
        const todo = compare.items.filter((i) => i.kind === "found_only" && !i.ignored);
        if (!window.confirm(tr("Add all {{value}} discovered links to your map?", { value: n(todo.length) }))) return;
        setBusy(true);
        let done = 0;
        for (const item of todo) {
            try { await api.post("/api/topology/discovery/compare/add", { key: item.key }); done += 1; } catch { /* listed again below */ }
        }
        setNotice({ ok: done === todo.length, text: tr("{{done}} of {{total}} links added to your map.", { done: n(done), total: n(todo.length) }) });
        await refreshAll();
        setBusy(false);
    };

    const [reading, setReading] = useState(false);
    const readNow = async () => {
        setReading(true);
        try {
            const { data } = await api.post("/api/topology/discovery/read-now");
            setNotice({ ok: true, text: tr("Read {{value}} devices.", { value: n(data?.devices_read ?? 0) }) });
            await refreshAll();
        } catch (e) {
            setNotice({ ok: false, text: errorText(e, tr("The devices could not be read")) });
        } finally {
            setReading(false);
        }
    };

    const arrange = () => {
        if (view !== "found" && canWrite
            && !window.confirm(tr("Arrange every device in layers, the outside world and firewalls on top? The places you dragged them to are replaced."))) return;
        setArrangeSeq((s) => s + 1);
    };
    const saveArranged = async (positions) => {
        if (!canWrite) return;
        const assets = positions.filter((p) => /^\d+$/.test(p.id))
            .map((p) => ({ asset_id: Number(p.id), pos_x: Math.round(p.x), pos_y: Math.round(p.y) }));
        try {
            if (assets.length) await api.put("/api/topology/nodes/positions", { positions: assets });
            for (const p of positions.filter((x) => x.id.startsWith("c-"))) {
                await dispatch(updateCloud({ cloudId: Number(p.id.slice(2)), changes: { pos_x: Math.round(p.x), pos_y: Math.round(p.y) } }));
            }
            dispatch(fetchTopology());
        } catch (e) {
            setNotice({ ok: false, text: errorText(e, tr("The new places could not be saved")) });
        }
    };

    const exportAs = async (kind) => {
        const snap = exportRef.current?.();
        if (!snap) return;
        const title = `${tr("Topology")} — ${VIEW_LABEL[view]}`;
        const name = `ngcorion-topology-${view}`;
        if (kind === "drawio") {
            download(`${name}.drawio`, new Blob([toDrawio(snap.nodes, snap.edges, snap.groups, { title })], { type: "application/xml" }));
            return;
        }
        const svg = toSvg(snap.nodes, snap.edges, snap.groups, { title, rtl: currentLanguage() === "fa" });
        if (kind === "svg") download(`${name}.svg`, new Blob([svg], { type: "image/svg+xml" }));
        else {
            try { download(`${name}.png`, await svgToPng(svg)); } catch { setNotice({ ok: false, text: tr("The picture could not be made") }); }
        }
    };

    const pickItem = (key) => {
        setSelectedKey(key);
        if (key) document.querySelector(`.topo-diff[data-key="${CSS.escape(key)}"]`)?.scrollIntoView({ block: "nearest", behavior: "smooth" });
    };
    const found = links.filter((l) => l.origin === "lldp" || l.origin === "cdp");
    const missing = found.filter((l) => l.missing_since).length;

    useEffect(() => {
        if (!error && !successMessage) return;
        const timer = setTimeout(() => dispatch(clearMessages()), 4000);
        return () => clearTimeout(timer);
    }, [error, successMessage, dispatch]);

    const handleConnect = (payload) => {
        dispatch(createTopologyLink(payload));
    };

    const handleEdgeClick = (link) => {
        setSelectedLink(link);
    };

    const handleNodeDragStop = (assetId, posX, posY) => {
        dispatch(saveNodePosition({ assetId, posX, posY }));
    };

    const handleUpdateSelected = (field, value) => {
        setSelectedLink((prev) => ({ ...prev, [field]: value }));
    };

    const handleSaveSelected = () => {
        if (!selectedLink || selectedLink.link_type === "hosted") return;
        const { id, source_interface, destination_interface, link_type, speed_mbps, vlan, subnet, status } =
            selectedLink;
        dispatch(
            updateTopologyLink({
                linkId: id,
                changes: { source_interface, destination_interface, link_type, speed_mbps, vlan, subnet, status },
            })
        );
    };

    const handleDeleteSelected = () => {
        if (!selectedLink || selectedLink.link_type === "hosted") return;
        dispatch(deleteTopologyLink(selectedLink.id));
        setSelectedLink(null);
    };

    const handleSaveCloud = async () => {
        const { id, kind, label, provider, notes } = selectedCloud;
        const body = { kind, label: (label || "").trim(), provider: provider || null, notes: notes || null };
        const res = await dispatch(id ? updateCloud({ cloudId: id, changes: body }) : createCloud(body));
        if (!res.error) setSelectedCloud(null);
    };

    const handleDeleteCloud = () => {
        dispatch(deleteCloud(selectedCloud.id));
        setSelectedCloud(null);
    };

    const handleSaveCloudLink = () => {
        const { id, interface: iface, circuit_id, speed_mbps, status } = selectedCloudLink;
        dispatch(updateCloudLink({ linkId: id, changes: { interface: iface || null, circuit_id: circuit_id || null,
                                                           speed_mbps, status } }));
    };

    const handleDeleteCloudLink = () => {
        dispatch(deleteCloudLink(selectedCloudLink.id));
        setSelectedCloudLink(null);
    };

    const handleValidate = () => {
        setShowValidation(true);
        dispatch(validateTopology());
    };

    const nodeById = (id) => nodes.find((node) => node.id === Number(id));
    const cloudById = (id) => clouds.find((c) => c.id === id);
    const tabs = (
        <div className="topology-tabs" role="tablist" aria-label={tr("Topology")}>
            <button type="button" role="tab" aria-selected={tab === "map"} className={`topology-tab ${tab === "map" ? "is-on" : ""}`}
                    onClick={() => go("map")}>{tr("Map")}</button>
            <button type="button" role="tab" aria-selected={tab === "neighbors"} className={`topology-tab ${tab === "neighbors" ? "is-on" : ""}`}
                    onClick={() => go("neighbors")}>{tr("Neighbours (LLDP/CDP)")}</button>
            {/* The other half of the picture: the map shows where things are,
                the register shows which ranges they come from. */}
            {canSeeIpam && (
                <Link to="/ipam" className="topology-tab">{tr("IP address register")}</Link>
            )}
        </div>
    );

    if (tab === "neighbors") {
        return (
            <div className="topology-container">
                <div className="topology-toolbar">{tabs}</div>
                <TopologyNeighbors onShowLink={(id) => go("map", id)} />
            </div>
        );
    }

    return (
        <div className="topology-container">
            <div className="topology-toolbar topology-toolbar-views">
                <div className="topo-left">
                    {tabs}
                    <div className="topo-seg" role="tablist" aria-label={tr("View")}>
                        {VIEWS.map((v) => (
                            <button key={v} type="button" role="tab" aria-selected={view === v} className={view === v ? "is-on" : ""}
                                    onClick={() => setView(v)}>
                                {VIEW_LABEL[v]}
                                {v === "compare" && compare && (compare.summary.ports + compare.summary.drawn_only + compare.summary.found_only) > 0 && (
                                    <span className="topo-seg-badge">{n(compare.summary.ports + compare.summary.drawn_only + compare.summary.found_only)}</span>
                                )}
                            </button>
                        ))}
                    </div>
                </div>
                <div className="topology-toolbar-actions">
                    <label className="topo-groupby">
                        <span>{tr("Boxes")}</span>
                        <select value={groupBy} onChange={(e) => setGroupBy(e.target.value)}>
                            <option value="">{tr("None")}</option>
                            <option value="site">{tr("By location")}</option>
                            <option value="zone">{tr("By network zone")}</option>
                        </select>
                    </label>
                    <button className="topology-btn" onClick={arrange} disabled={!model.nodes.length}>
                        <i className="fa-solid fa-sitemap" /> {" "}{tr("Auto-arrange")}
                    </button>
                    {canWrite && view !== "mine" && (
                        <button className="topology-btn" onClick={readNow} disabled={reading}>
                            <i className={`fa-solid ${reading ? "fa-spinner fa-spin" : "fa-tower-broadcast"}`} /> {" "}{reading ? tr("Reading…") : tr("Read now")}
                        </button>
                    )}
                    {view === "mine" && (
                        <button className="topology-btn" onClick={() => openCloud({ ...NEW_CLOUD })}>
                            <i className="fa-solid fa-cloud" /> {" "}{tr("Add external network")}
                        </button>
                    )}
                    <button className="topology-btn" onClick={() => refreshAll()} disabled={isLoading} aria-label={tr("Refresh")} title={tr("Refresh")}>
                        <i className="fa-solid fa-arrows-rotate" />
                    </button>
                    <details className="topo-export">
                        <summary className="topology-btn"><i className="fa-solid fa-download" /> {tr("Export")}</summary>
                        <div className="topo-export-menu">
                            <button type="button" onClick={(e) => { e.currentTarget.closest("details").open = false; exportAs("svg"); }}>{tr("SVG picture")}</button>
                            <button type="button" onClick={(e) => { e.currentTarget.closest("details").open = false; exportAs("png"); }}>{tr("PNG picture")}</button>
                            <button type="button" onClick={(e) => { e.currentTarget.closest("details").open = false; exportAs("drawio"); }}>{tr("draw.io file")}</button>
                        </div>
                    </details>
                    {view === "mine" && (
                        <button className="topology-btn topology-btn-primary" onClick={handleValidate}>
                            <i className="fa-solid fa-clipboard-check" /> {" "}{tr("Validate")}
                        </button>
                    )}
                </div>
            </div>
            <div className="topo-explain">
                <p>{VIEW_EXPLAIN[view]}</p>
                <div className="topo-status">
                    {compare && view !== "mine" ? (
                        <>
                            <span>{tr("Last LLDP/CDP read")}: <b>{compare.coverage.last_read_at ? formatWhen(compare.coverage.last_read_at) : tr("never")}</b></span>
                            <span>{tr("Devices reporting")}: <b>{tr("{{reporting}} of {{sources}}", { reporting: n(compare.coverage.reporting), sources: n(compare.coverage.sources) })}</b></span>
                            <span>{tr("Discovered links")}: <b>{n(compare.summary.found_links)}</b></span>
                            <span>{tr("Links on your map")}: <b>{n(compare.summary.drawn_links)}</b></span>
                        </>
                    ) : (
                        <>
                            <span>{tr("{{length}} assets", { length: n(nodes.length) })}</span>
                            <span>{tr("{{length}} links", { length: n(links.length) })}</span>
                            {clouds.length > 0 && <span>{tr("{{value}} external networks", { value: n(clouds.length) })}</span>}
                            {found.length > 0 && <span>{tr("{{value}} found by LLDP/CDP", { value: n(found.length) })}</span>}
                            {missing > 0 && <span className="topology-missing-count">{tr("{{value}} no longer reported", { value: n(missing) })}</span>}
                        </>
                    )}
                </div>
            </div>

            {(error || successMessage || notice) && (
                <div className={`topology-toast ${error || (notice && !notice.ok && !successMessage) ? "topology-toast-error" : "topology-toast-success"}`} role="status">
                    {error || successMessage || notice.text}
                </div>
            )}

            <div className="topology-body">
                <div className="topology-canvas-wrap">
                    {isLoading && !nodes.length ? (
                        <div className="topology-empty">{tr("Loading topology…")}</div>
                    ) : view !== "mine" && !compare ? (
                        <div className="topology-empty">{compareError || tr("Comparing with what the devices report…")}</div>
                    ) : model.nodes.length === 0 ? (
                        <div className="topology-empty">
                            {view === "found"
                                ? tr("The devices report no links yet. Give the routers and switches an SNMP credential (NOC → Hosts) and turn on LLDP or CDP on them.")
                                : tr("No assets yet. Add assets in Asset Management to see them here.")}
                        </div>
                    ) : (
                        <TopologyCanvas
                            model={model}
                            view={view}
                            groupBy={groupBy}
                            arrangeSeq={arrangeSeq}
                            selectedKey={selectedKey}
                            exportRef={exportRef}
                            onArranged={saveArranged}
                            onItemClick={pickItem}
                            onConnect={handleConnect}
                            onEdgeClick={handleEdgeClick}
                            onNodeDragStop={handleNodeDragStop}
                            onConnectCloud={(payload) => dispatch(createCloudLink(payload))}
                            onCloudClick={(id) => { const c = cloudById(id); if (c) openCloud({ ...c }); }}
                            onCloudLinkClick={(cl) => openCloudLink({ ...cl })}
                            onCloudDragStop={(cloudId, posX, posY) =>
                                dispatch(updateCloud({ cloudId, changes: { pos_x: posX, pos_y: posY } }))}
                        />
                    )}
                    <div className="topology-hint">
                        {view === "mine" && <>
                            {tr("Drag a device to rearrange it - the layout is saved. Drag from a device's port to another device's port to create a link. Click a link to edit it.")}
                            {" "}{tr("Add external network draws the Internet, MPLS, a WAN or a cloud: drag from a device's port to it to connect the device.")}
                        </>}
                        {view === "found" && tr("Arranged by itself after every read; dragging here is not saved. A device with an orange frame does not report its neighbours.")}
                        {view === "compare" && tr("Click a link or a difference to pick it out. A device with an orange frame does not report its neighbours, so its links cannot be checked.")}
                        <div className="topology-legend">
                            {LEGEND[view].map(([k, label]) => <span key={k}><i className={`topo-key topo-key-${k}`} />{label}</span>)}
                            {view !== "mine" && <span><i className="topo-key-silent" />{tr("Does not report its neighbours")}</span>}
                        </div>
                    </div>
                </div>

                {view !== "mine" && compare && (
                    <ComparePanel data={compare} view={view} selectedKey={selectedKey} canWrite={canWrite} busy={busy}
                                  onPick={pickItem} onAct={act} onAddAll={addAll} onAddAsset={(item) => setAddAsset(item)} />
                )}

                {view === "mine" && selectedLink && (
                    <aside className="topology-panel">
                        <div className="topology-panel-header">
                            <h3>{selectedLink.link_type === "hosted" ? tr("Hosted-on relationship") : tr("Link details")}</h3>
                            <button className="topology-panel-close" onClick={() => setSelectedLink(null)}>
                                <i className="fa-solid fa-xmark" />
                            </button>
                        </div>
                        <div className="topology-panel-body">
                            <div className="topology-field">
                                <label>{selectedLink.link_type === "hosted" ? tr("Server") : tr("From")}</label>
                                <div className="topology-field-static">
                                    {nodeById(String(selectedLink.source_asset_id))?.name || selectedLink.source_asset_id}
                                    {selectedLink.source_interface ? ` (${selectedLink.source_interface})` : ""}
                                </div>
                            </div>
                            <div className="topology-field">
                                <label>{selectedLink.link_type === "hosted" ? tr("Hosted asset") : tr("Destination")}</label>
                                <div className="topology-field-static">
                                    {nodeById(String(selectedLink.destination_asset_id))?.name ||
                                        selectedLink.destination_asset_id}
                                    {selectedLink.destination_interface
                                        ? ` (${selectedLink.destination_interface})`
                                        : ""}
                                </div>
                            </div>
                            {selectedLink.link_type !== "hosted" && (
                                <div className="topology-field">
                                    <label>{tr("Origin")}</label>
                                    <p className="topology-field-note">
                                        {ORIGIN[selectedLink.origin]
                                            ? tr("Found in the devices' {{protocol}} tables.", { protocol: ORIGIN[selectedLink.origin] })
                                            : tr("Drawn by hand.")}
                                        {selectedLink.last_seen_at && <> {tr("Last reported {{when}}.", { when: formatDateTime(selectedLink.last_seen_at) })}</>}
                                    </p>
                                    {selectedLink.missing_since && (
                                        <p className="topology-field-note is-warn">
                                            {tr("The devices stopped reporting this link on {{when}}: the cable may be unplugged or moved. It is removed after 30 days.",
                                                { when: formatDateTime(selectedLink.missing_since) })}
                                        </p>
                                    )}
                                </div>
                            )}
                            {selectedLink.link_type === "hosted" ? (
                                <>
                                    {selectedLink.vlan && (
                                        <div className="topology-field">
                                            <label>{tr("VLAN")}</label>
                                            <div className="topology-field-static">{selectedLink.vlan}</div>
                                        </div>
                                    )}
                                    <p className="topology-panel-hint">
                                        {tr("Set from Asset Management → the hosted asset's \"Hosted on server\" field, not editable here.")}
                                    </p>
                                </>
                            ) : (
                                <>
                                    <div className="topology-field">
                                        <label>{tr("Link type")}</label>
                                        <select
                                            value={selectedLink.link_type || "ethernet"}
                                            onChange={(e) => handleUpdateSelected("link_type", e.target.value)}
                                        >
                                            {LINK_TYPES.map((t) => (
                                                <option key={t} value={t}>
                                                    {t}
                                                </option>
                                            ))}
                                        </select>
                                    </div>
                                    <div className="topology-field">
                                        <label>{tr("Status")}</label>
                                        <select
                                            value={selectedLink.status || "active"}
                                            onChange={(e) => handleUpdateSelected("status", e.target.value)}
                                        >
                                            {LINK_STATUSES.map((s) => (
                                                <option key={s} value={s}>
                                                    {s}
                                                </option>
                                            ))}
                                        </select>
                                    </div>
                                    <div className="topology-field">
                                        <label>{tr("Speed (Mbps)")}</label>
                                        <input
                                            type="number"
                                            value={selectedLink.speed_mbps ?? ""}
                                            onChange={(e) =>
                                                handleUpdateSelected(
                                                    "speed_mbps",
                                                    e.target.value ? Number(e.target.value) : null
                                                )
                                            }
                                        />
                                    </div>
                                    <div className="topology-field">
                                        <label>{tr("VLAN")}</label>
                                        <input
                                            type="text"
                                            value={selectedLink.vlan || ""}
                                            onChange={(e) => handleUpdateSelected("vlan", e.target.value || null)}
                                        />
                                    </div>
                                    <div className="topology-field">
                                        <label>{tr("Subnet")}</label>
                                        <input
                                            type="text"
                                            value={selectedLink.subnet || ""}
                                            onChange={(e) => handleUpdateSelected("subnet", e.target.value || null)}
                                        />
                                    </div>
                                </>
                            )}
                        </div>
                        {selectedLink.link_type !== "hosted" && (
                            <div className="topology-panel-footer">
                                <button className="topology-btn topology-btn-danger" onClick={handleDeleteSelected}
                                        title={ORIGIN[selectedLink.origin] ? tr("Not drawn again at the next read; Neighbours → Add to map brings it back.") : undefined}>
                                    {ORIGIN[selectedLink.origin] ? tr("Remove from map") : tr("Delete")}
                                </button>
                                <button
                                    className="topology-btn topology-btn-primary"
                                    onClick={handleSaveSelected}
                                    disabled={isMutating}
                                >
                                    {tr("Save")}
                                </button>
                            </div>
                        )}
                    </aside>
                )}

                {view === "mine" && selectedCloud && (
                    <aside className="topology-panel" aria-label={tr("External network")}>
                        <div className="topology-panel-header">
                            <h3>{selectedCloud.id ? tr("External network") : tr("Add external network")}</h3>
                            <button className="topology-panel-close" onClick={() => setSelectedCloud(null)}
                                    aria-label={tr("Close")}>
                                <i className="fa-solid fa-xmark" />
                            </button>
                        </div>
                        <div className="topology-panel-body">
                            <div className="topology-field">
                                <label htmlFor="cloud-kind">{tr("Kind")}</label>
                                <select id="cloud-kind" value={selectedCloud.kind}
                                        onChange={(e) => setSelectedCloud((c) => ({ ...c, kind: e.target.value }))}>
                                    {CLOUD_KINDS.map((k) => <option key={k} value={k}>{iconLabel(k)}</option>)}
                                </select>
                            </div>
                            <div className="topology-field">
                                <label htmlFor="cloud-label">{tr("Name")}</label>
                                <input id="cloud-label" type="text" maxLength={120} value={selectedCloud.label || ""}
                                       placeholder={iconLabel(selectedCloud.kind)}
                                       onChange={(e) => setSelectedCloud((c) => ({ ...c, label: e.target.value }))} />
                            </div>
                            <div className="topology-field">
                                <label htmlFor="cloud-provider">{tr("Provider")}</label>
                                <input id="cloud-provider" type="text" maxLength={120} value={selectedCloud.provider || ""}
                                       onChange={(e) => setSelectedCloud((c) => ({ ...c, provider: e.target.value }))} />
                            </div>
                            <div className="topology-field">
                                <label htmlFor="cloud-notes">{tr("Notes")}</label>
                                <textarea id="cloud-notes" rows={3} maxLength={2000} value={selectedCloud.notes || ""}
                                          onChange={(e) => setSelectedCloud((c) => ({ ...c, notes: e.target.value }))} />
                            </div>
                            <p className="topology-panel-hint">
                                {tr("Not an asset: it is not counted in the inventory or the license. Architecture Validation reads it: the Internet and a partner are outside, MPLS, a WAN, SD-WAN and LTE are the WAN, a public cloud is the Cloud.")}
                            </p>
                            {selectedCloud.id && (
                                <p className="topology-field-note">
                                    {tr("{{value}} devices connected", {
                                        value: n(cloudLinks.filter((l) => l.cloud_id === selectedCloud.id).length) })}
                                </p>
                            )}
                        </div>
                        <div className="topology-panel-footer">
                            {selectedCloud.id && (
                                <button className="topology-btn topology-btn-danger" onClick={handleDeleteCloud}>
                                    {tr("Delete")}
                                </button>
                            )}
                            <button className="topology-btn topology-btn-primary" onClick={handleSaveCloud}
                                    disabled={!(selectedCloud.label || "").trim()}>
                                {selectedCloud.id ? tr("Save") : tr("Add")}
                            </button>
                        </div>
                    </aside>
                )}

                {view === "mine" && selectedCloudLink && (
                    <aside className="topology-panel" aria-label={tr("Connection to an external network")}>
                        <div className="topology-panel-header">
                            <h3>{tr("Connection to an external network")}</h3>
                            <button className="topology-panel-close" onClick={() => setSelectedCloudLink(null)}
                                    aria-label={tr("Close")}>
                                <i className="fa-solid fa-xmark" />
                            </button>
                        </div>
                        <div className="topology-panel-body">
                            <div className="topology-field">
                                <label>{tr("External network")}</label>
                                <div className="topology-field-static">
                                    {cloudById(selectedCloudLink.cloud_id)?.label}
                                    {" "}({iconLabel(cloudById(selectedCloudLink.cloud_id)?.kind)})
                                </div>
                            </div>
                            <div className="topology-field">
                                <label>{tr("Device")}</label>
                                <div className="topology-field-static">
                                    {nodeById(selectedCloudLink.asset_id)?.name || selectedCloudLink.asset_id}
                                </div>
                            </div>
                            <div className="topology-field">
                                <label htmlFor="cl-interface">{tr("Interface")}</label>
                                <input id="cl-interface" type="text" dir="ltr" maxLength={100}
                                       value={selectedCloudLink.interface || ""}
                                       onChange={(e) => setSelectedCloudLink((l) => ({ ...l, interface: e.target.value }))} />
                            </div>
                            <div className="topology-field">
                                <label htmlFor="cl-circuit">{tr("Circuit ID")}</label>
                                <input id="cl-circuit" type="text" dir="ltr" maxLength={100}
                                       value={selectedCloudLink.circuit_id || ""}
                                       onChange={(e) => setSelectedCloudLink((l) => ({ ...l, circuit_id: e.target.value }))} />
                            </div>
                            <div className="topology-field">
                                <label htmlFor="cl-speed">{tr("Speed (Mbps)")}</label>
                                <input id="cl-speed" type="number" min={0} value={selectedCloudLink.speed_mbps ?? ""}
                                       onChange={(e) => setSelectedCloudLink((l) => ({
                                           ...l, speed_mbps: e.target.value ? Number(e.target.value) : null }))} />
                            </div>
                            <div className="topology-field">
                                <label htmlFor="cl-status">{tr("Status")}</label>
                                <select id="cl-status" value={selectedCloudLink.status || "active"}
                                        onChange={(e) => setSelectedCloudLink((l) => ({ ...l, status: e.target.value }))}>
                                    {LINK_STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
                                </select>
                            </div>
                        </div>
                        <div className="topology-panel-footer">
                            <button className="topology-btn topology-btn-danger" onClick={handleDeleteCloudLink}>
                                {tr("Delete")}
                            </button>
                            <button className="topology-btn topology-btn-primary" onClick={handleSaveCloudLink}>
                                {tr("Save")}
                            </button>
                        </div>
                    </aside>
                )}

                {view === "mine" && showValidation && (
                    <aside className="topology-panel">
                        <div className="topology-panel-header">
                            <h3>{tr("Validation")}</h3>
                            <button className="topology-panel-close" onClick={() => setShowValidation(false)}>
                                <i className="fa-solid fa-xmark" />
                            </button>
                        </div>
                        <div className="topology-panel-body">
                            {validation.isLoading ? (
                                <div className="topology-empty">{tr("Checking…")}</div>
                            ) : validation.findings.length === 0 ? (
                                <div className="topology-empty">{tr("No structural issues found.")}</div>
                            ) : (
                                <ul className="topology-findings">
                                    {validation.findings.map((f, i) => (
                                        <li key={i} className="topology-finding">
                                            <span className={`topo-badge ${SEVERITY_CLASS[f.severity] || ""}`}>
                                                {tv(f.severity)}
                                            </span>
                                            <span>{f.message}</span>
                                        </li>
                                    ))}
                                </ul>
                            )}
                        </div>
                    </aside>
                )}
            </div>
            {addAsset && (
                <AddAssetDrawer
                    neighbor={{
                        id: addAsset.neighbor_id, remote_name: addAsset.remote_name, guess_icon: addAsset.guess_icon,
                        chassis_id: addAsset.chassis_id, chassis_kind: addAsset.chassis_kind, remote_mgmt_ip: addAsset.remote_mgmt_ip,
                        vendor: addAsset.vendor, local_port: addAsset.local_port,
                        device: { id: addAsset.a, name: compare?.assets?.[addAsset.a] ?? `#${addAsset.a}` },
                    }}
                    onClose={() => setAddAsset(null)}
                    onDone={() => { setAddAsset(null); setNotice({ ok: true, text: tr("Added to the inventory and to your map.") }); refreshAll(); }}
                />
            )}
        </div>
    );
};

export default TopologyDashboard;
