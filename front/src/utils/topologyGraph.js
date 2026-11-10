/**
 * Topology > Map: the three views as one graph model, a layered layout, location / zone boxes and
 * the exports (SVG, PNG through the SVG, draw.io). Pure functions; TopologyCanvas draws the model
 * with React Flow and TopologyDashboard exports it.
 *
 *   mine     the map the organisation draws (links, external networks, hosted VMs)
 *   found    only what the devices report over LLDP/CDP (GET /api/topology/discovery/compare "found"),
 *            unknown neighbours as ghost nodes, arranged in layers by itself
 *   compare  both: each drawn link coloured by what the devices say, plus the links only they report
 *
 * Model: { nodes: [{ id, kind: asset|cloud|ghost, assetId, cloudId, neighborId, name, sub, icon,
 *          typeName, badge, ports, portCount, silent, site, floor, room, zone, x, y }],
 *          edges: [{ id, source, target, sp, tp, status, label, link, cloudLink, key, ignored }] }
 */

import { portKey } from "./devicePorts.js";

export const VIEWS = ["mine", "found", "compare"];

// How each status is drawn (the legend reads the same table).
export const EDGE_STYLE = {
    drawn: { color: "#1e3a5f" },
    fiber: { color: "#0891b2" },
    wireless: { color: "#7c3aed" },
    logical: { color: "#9ca3af" },
    hosted: { color: "#9333ea", dash: "5 4" },
    planned: { color: "#9ca3af", dash: "5 4" },
    external: { color: "#0f766e" },
    missing: { color: "#dc2626", dash: "6 4", width: 2.5 },
    found: { color: "#1e3a5f" },
    ok: { color: "#16a34a" },
    ports: { color: "#dc2626", width: 2.5 },
    drawn_only: { color: "#d97706", dash: "7 5", width: 2.5 },
    unverifiable: { color: "#d97706", dash: "2 4", width: 2 },
    found_only: { color: "#2563eb", width: 2.5 },
    ghost: { color: "#9ca3af", dash: "2 4" },
};

export const NODE_W = 112;
export const NODE_H = 96;
const GAP_X = 56;
const GAP_Y = 150;

export const nodeWidth = (node) => (node.ports?.length ? Math.max(NODE_W, node.ports.length * 9) : NODE_W);

const assetNode = (a, silent) => ({
    id: String(a.id), kind: "asset", assetId: a.id, name: a.name, sub: a.ip_address || a.hostname || "",
    icon: a.icon, typeName: a.type_name, badge: a.icon_badge, ports: a.interfaces?.length ? a.interfaces : null,
    portCount: a.port_count, silent: !!silent, site: a.site, floor: a.floor, room: a.room, zone: a.zone,
    x: a.pos_x, y: a.pos_y,
});

const ghostNode = (item) => ({
    id: `g-${item.neighbor_id}`, kind: "ghost", neighborId: item.neighbor_id, name: item.remote_name || item.remote_mgmt_ip || "?",
    sub: item.remote_mgmt_ip || item.remote_description || "", icon: item.guess_icon || "other", hostId: String(item.a),
    x: null, y: null,
});

const ghostEdge = (item) => ({
    id: `u-${item.neighbor_id}`, source: String(item.a), target: `g-${item.neighbor_id}`, sp: item.local_port,
    tp: item.remote_port, status: "ghost", key: item.key, ignored: item.ignored,
});

function drawnStatus(link) {
    if (link.missing_since) return "missing";
    if (link.link_type === "hosted") return "hosted";
    if (link.status === "planned") return "planned";
    return { fiber: "fiber", wireless: "wireless", logical: "logical" }[link.link_type] || "drawn";
}

/** The graph a view shows. `graph` is GET /api/topology/, `compare` GET /api/topology/discovery/compare. */
export function buildView(view, graph, compare) {
    const { nodes = [], links = [], clouds = [], cloudLinks = [] } = graph;
    const silent = new Set((compare?.coverage?.silent || []).map((s) => s.asset_id));
    const byId = new Map(nodes.map((a) => [a.id, a]));
    const items = compare?.items || [];
    const unknown = items.filter((i) => i.kind === "unknown");

    if (view === "found" && compare) {
        const ids = new Set();
        for (const f of compare.found) { ids.add(f.a); ids.add(f.b); }
        for (const i of unknown) ids.add(i.a);
        for (const s of compare.coverage.silent) ids.add(s.asset_id);
        const out = [...ids].filter((id) => byId.has(id)).map((id) => ({ ...assetNode(byId.get(id), silent.has(id)), x: null, y: null }));
        const edges = compare.found.map((f) => ({
            id: f.key, source: String(f.a), target: String(f.b), sp: f.ports[0], tp: f.ports[1], status: "found", key: f.key,
        }));
        return { nodes: out.concat(unknown.map(ghostNode)), edges: edges.concat(unknown.map(ghostEdge)) };
    }

    const out = nodes.map((a) => assetNode(a, view === "compare" && silent.has(a.id)));
    const cloudNodes = clouds.map((c) => ({
        id: `c-${c.id}`, kind: "cloud", cloudId: c.id, name: c.label, sub: c.provider || "", icon: c.kind, x: c.pos_x, y: c.pos_y,
    }));
    const cloudEdges = cloudLinks.map((cl) => ({
        id: `cl-${cl.id}`, source: `c-${cl.cloud_id}`, target: String(cl.asset_id), sp: null, tp: cl.interface,
        status: cl.status === "planned" ? "planned" : "external", label: cl.circuit_id || undefined, cloudLink: cl,
    }));
    const drawn = (link) => ({
        id: String(link.id), source: String(link.source_asset_id), target: String(link.destination_asset_id),
        sp: link.source_interface, tp: link.destination_interface, status: drawnStatus(link),
        label: link.vlan ? `VLAN ${link.vlan}` : undefined, link,
    });

    if (view !== "compare" || !compare) {
        return { nodes: out.concat(cloudNodes), edges: links.map(drawn).concat(cloudEdges) };
    }

    // compare: every drawn link with what the devices say about it, and what only they report
    const okIds = new Map(compare.ok.map((o) => [o.link_id, o]));
    const byLink = new Map(items.filter((i) => i.link_id).map((i) => [i.link_id, i]));
    const edges = links.map((link) => {
        const e = drawn(link);
        const item = byLink.get(link.id);
        if (okIds.has(link.id)) return { ...e, status: "ok" };
        if (!item) return e;                                       // planned, hosted: not compared
        if (item.kind === "ports") {
            return { ...e, status: "ports", sp: item.found[0], tp: item.found[1], drawnPorts: item.drawn, key: item.key, ignored: item.ignored };
        }
        return { ...e, status: item.verifiable ? "drawn_only" : "unverifiable", key: item.key, ignored: item.ignored };
    });
    const foundOnly = items.filter((i) => i.kind === "found_only").map((i) => ({
        id: i.key, source: String(i.a), target: String(i.b), sp: i.found[0], tp: i.found[1], status: "found_only",
        key: i.key, ignored: i.ignored,
    }));
    return {
        nodes: out.concat(cloudNodes, unknown.map(ghostNode)),
        edges: edges.concat(foundOnly, cloudEdges, unknown.map(ghostEdge)),
    };
}

// ── layout ──────────────────────────────────────────────────────────────────

// Which devices start the layers: the outside world, then firewalls, then routers.
const TIER = (node) => {
    if (node.kind === "cloud") return 0;
    const icon = String(node.icon || "").toLowerCase();
    if (/firewall|utm|waf/.test(icon)) return 1;
    if (/router|gateway/.test(icon)) return 2;
    if (/core|switch_l3|l3/.test(icon)) return 3;
    return 9;
};

export const groupKey = (node, groupBy) => {
    if (groupBy === "site") return node.site ? [node.site, node.floor].filter(Boolean).join(" · ") : "";
    if (groupBy === "zone") return node.zone || "";
    return "";
};

/**
 * Layers from the edge of the network inwards: the external networks, firewalls and routers on top,
 * each device one layer below the first device it hangs off; within a layer, under the devices
 * above it (and, when grouping, next to the others of its group). Devices without links go last.
 * Returns { id: { x, y } }.
 */
export function layered(nodes, edges, groupBy = "") {
    const ids = nodes.map((n) => n.id);
    const node = new Map(nodes.map((n) => [n.id, n]));
    const adj = new Map(ids.map((id) => [id, new Set()]));
    for (const e of edges) {
        if (adj.has(e.source) && adj.has(e.target) && e.source !== e.target) {
            adj.get(e.source).add(e.target);
            adj.get(e.target).add(e.source);
        }
    }
    const byName = (a, b) => String(node.get(a).name).localeCompare(String(node.get(b).name)) || (a < b ? -1 : 1);
    const pos = {};
    let left = 0;
    const seen = new Set();
    const lone = [];
    for (const start of [...ids].sort(byName)) {
        if (seen.has(start)) continue;
        if (!adj.get(start).size) { seen.add(start); lone.push(start); continue; }
        // one connected part
        const part = [];
        const stack = [start];
        seen.add(start);
        while (stack.length) {
            const id = stack.pop();
            part.push(id);
            for (const m of adj.get(id)) if (!seen.has(m)) { seen.add(m); stack.push(m); }
        }
        const best = Math.min(...part.map((id) => TIER(node.get(id))));
        let roots = part.filter((id) => TIER(node.get(id)) === best);
        if (best === 9) {
            const top = Math.max(...part.map((id) => adj.get(id).size));
            roots = [part.filter((id) => adj.get(id).size === top).sort(byName)[0]];
        }
        const level = new Map(roots.map((r) => [r, 0]));
        let frontier = roots.sort(byName);
        const layers = [frontier];
        while (frontier.length) {
            const next = [];
            for (const id of frontier) {
                for (const m of [...adj.get(id)].sort(byName)) {
                    if (!level.has(m)) { level.set(m, layers.length); next.push(m); }
                }
            }
            if (next.length) layers.push(next);
            frontier = next;
        }
        // order each layer under its parents, then lay it out centred on the widest layer
        const order = new Map();
        layers[0].forEach((id, i) => order.set(id, i));
        for (let l = 1; l < layers.length; l++) {
            const bary = (id) => {
                const up = [...adj.get(id)].filter((m) => level.get(m) === l - 1);
                return up.length ? up.reduce((s, m) => s + order.get(m), 0) / up.length : 0;
            };
            layers[l].sort((a, b) => {
                const ga = groupKey(node.get(a), groupBy), gb = groupKey(node.get(b), groupBy);
                if (groupBy && ga !== gb) return ga.localeCompare(gb);
                return bary(a) - bary(b) || byName(a, b);
            });
            layers[l].forEach((id, i) => order.set(id, i));
        }
        const widthOf = (layer) => layer.reduce((s, id) => s + nodeWidth(node.get(id)) + GAP_X, -GAP_X);
        const widest = Math.max(...layers.map(widthOf));
        layers.forEach((layer, l) => {
            let x = left + (widest - widthOf(layer)) / 2;
            for (const id of layer) {
                pos[id] = { x: Math.round(x), y: l * GAP_Y };
                x += nodeWidth(node.get(id)) + GAP_X;
            }
        });
        left += widest + GAP_X * 2;
    }
    if (lone.length) {
        const bottom = Object.values(pos).reduce((m, p) => Math.max(m, p.y + GAP_Y), 0);
        const perRow = Math.max(4, Math.ceil(Math.sqrt(lone.length * 2)));
        lone.forEach((id, i) => {
            pos[id] = { x: (i % perRow) * (NODE_W + GAP_X), y: bottom + Math.floor(i / perRow) * GAP_Y };
        });
    }
    return pos;
}

/**
 * Where each node is drawn: its saved place, else (never dragged) a layered place below the ones
 * placed by hand; a ghost under the device it hangs off. `all` arranges every node anew.
 */
export function place(model, { all = false, groupBy = "" } = {}) {
    const isFixed = (n) => !all && n.kind !== "ghost" && n.x != null && n.y != null;
    const fixed = model.nodes.filter(isFixed);
    const fixedIds = new Set(fixed.map((n) => n.id));
    // a ghost goes with the device it hangs off: laid out with it, or under it when that device stays put
    const free = model.nodes.filter((n) => !isFixed(n) && !(n.kind === "ghost" && fixedIds.has(n.hostId)));
    const pos = {};
    for (const n of fixed) pos[n.id] = { x: n.x, y: n.y };
    if (free.length) {
        const freeIds = new Set(free.map((n) => n.id));
        const auto = layered(free, model.edges.filter((e) => freeIds.has(e.source) && freeIds.has(e.target)), groupBy);
        const below = fixed.length ? Math.max(...fixed.map((n) => n.y)) + GAP_Y * 1.5 : 0;
        const startX = fixed.length ? Math.min(...fixed.map((n) => n.x)) : 0;
        for (const [id, p] of Object.entries(auto)) pos[id] = { x: p.x + startX, y: p.y + below };
    }
    const perHost = {};
    for (const g of model.nodes.filter((n) => n.kind === "ghost" && !pos[n.id])) {
        const host = pos[g.hostId] || { x: 0, y: 0 };
        const i = (perHost[g.hostId] = (perHost[g.hostId] ?? -1) + 1);
        pos[g.id] = { x: host.x + (i - 0.5) * (NODE_W + 24), y: host.y + GAP_Y };
    }
    return pos;
}

/** Boxes around the devices of one location (or zone): [{ id, label, x, y, w, h }]. */
export function groupBoxes(placed, groupBy) {
    if (!groupBy) return [];
    const groups = new Map();
    for (const n of placed) {
        const key = n.kind === "asset" ? groupKey(n, groupBy) : "";
        if (!key) continue;
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(n);
    }
    const PAD = 26;
    return [...groups.entries()].map(([label, members]) => {
        const x0 = Math.min(...members.map((n) => n.x)) - PAD;
        const y0 = Math.min(...members.map((n) => n.y)) - PAD;
        const x1 = Math.max(...members.map((n) => n.x + (n.w || nodeWidth(n)))) + PAD;
        const y1 = Math.max(...members.map((n) => n.y + (n.h || NODE_H))) + PAD + 14;
        return { id: `grp-${label}`, label, x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
    }).sort((a, b) => b.w * b.h - a.w * a.h);
}

// ── export ──────────────────────────────────────────────────────────────────

const xml = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Where an edge leaves a node: the port's place on its lower side, or its middle. */
function anchor(node, port, other) {
    const w = node.w || nodeWidth(node);
    const h = node.h || NODE_H;
    let x = node.x + w / 2;
    if (port && node.ports?.length) {
        const k = portKey(port);
        const i = node.ports.findIndex((p) => p === port || portKey(p) === k);
        if (i >= 0) x = node.x + ((i + 0.5) / node.ports.length) * w;
    }
    const below = other.y > node.y + h / 2;
    const above = other.y + (other.h || NODE_H) < node.y;
    return { x, y: above ? node.y : below ? node.y + h : node.y + h, dir: above ? -1 : 1 };
}

/**
 * The view as a standalone SVG: boxes, links (coloured as on screen, ports at both ends) and devices.
 * `placed` are the model's nodes with x, y (and w, h when measured); `title` is written on top.
 */
export function toSvg(placed, edges, groups, { title = "", rtl = false } = {}) {
    const byId = new Map(placed.map((n) => [n.id, n]));
    const all = placed.map((n) => [n.x, n.y, n.x + (n.w || nodeWidth(n)), n.y + (n.h || NODE_H)])
        .concat(groups.map((g) => [g.x, g.y, g.x + g.w, g.y + g.h]));
    const minX = Math.min(0, ...all.map((b) => b[0])) - 40;
    const minY = Math.min(0, ...all.map((b) => b[1])) - 70;
    const maxX = Math.max(400, ...all.map((b) => b[2])) + 40;
    const maxY = Math.max(200, ...all.map((b) => b[3])) + 40;
    const W = Math.ceil(maxX - minX), H = Math.ceil(maxY - minY);
    const font = "Vazirmatn, Tahoma, 'Segoe UI', Arial, sans-serif";
    const out = [`<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="${minX} ${minY} ${W} ${H}" font-family="${font}">`,
        `<rect x="${minX}" y="${minY}" width="${W}" height="${H}" fill="#ffffff"/>`];
    // with direction="rtl" "start" is the right edge, so the title begins at the right in Persian
    if (title) out.push(`<text x="${rtl ? maxX - 20 : minX + 20}" y="${minY + 34}" font-size="18" font-weight="700" fill="#0f172a" text-anchor="start" direction="${rtl ? "rtl" : "ltr"}">${xml(title)}</text>`);
    for (const g of groups) {
        out.push(`<rect x="${g.x}" y="${g.y}" width="${g.w}" height="${g.h}" rx="14" fill="#eef2f7" stroke="#cbd5e1" stroke-dasharray="4 4"/>`,
            `<text x="${g.x + 12}" y="${g.y + g.h - 10}" font-size="12" font-weight="600" fill="#475569">${xml(g.label)}</text>`);
    }
    for (const e of edges) {
        const a = byId.get(e.source), b = byId.get(e.target);
        if (!a || !b) continue;
        const s = EDGE_STYLE[e.status] || EDGE_STYLE.drawn;
        const p = anchor(a, e.sp, b), q = anchor(b, e.tp, a);
        const bend = Math.max(40, Math.abs(q.y - p.y) / 2);
        out.push(`<path d="M${p.x},${p.y} C${p.x},${p.y + p.dir * bend} ${q.x},${q.y + q.dir * bend} ${q.x},${q.y}" fill="none" stroke="${s.color}" stroke-width="${s.width || 2}"${s.dash ? ` stroke-dasharray="${s.dash}"` : ""}${e.ignored ? ' opacity="0.45"' : ""}/>`);
        const port = (pt, text) => text && out.push(`<text x="${pt.x + 4}" y="${pt.y + pt.dir * 14 + 3}" font-size="9" font-family="ui-monospace, Consolas, monospace" fill="${e.status === "ports" ? "#b91c1c" : "#334155"}" direction="ltr">${xml(text)}</text>`);
        port(p, e.sp);
        port(q, e.tp);
        if (e.label) out.push(`<text x="${(p.x + q.x) / 2}" y="${(p.y + q.y) / 2}" font-size="10" fill="#475569" text-anchor="middle">${xml(e.label)}</text>`);
    }
    for (const n of placed) {
        const w = n.w || nodeWidth(n), h = n.h || NODE_H;
        const stroke = n.silent ? "#d97706" : n.kind === "ghost" ? "#9ca3af" : "#cbd5e1";
        out.push(`<g><rect x="${n.x}" y="${n.y}" width="${w}" height="${h}" rx="10" fill="${n.kind === "ghost" ? "#f8fafc" : "#ffffff"}" stroke="${stroke}" stroke-width="${n.silent ? 2 : 1}"${n.kind === "ghost" ? ' stroke-dasharray="4 3"' : ""}/>`,
            `<text x="${n.x + w / 2}" y="${n.y + h / 2 - 2}" font-size="12" font-weight="600" fill="#0f172a" text-anchor="middle">${xml(n.name)}</text>`,
            n.sub ? `<text x="${n.x + w / 2}" y="${n.y + h / 2 + 15}" font-size="10" fill="#64748b" text-anchor="middle" direction="ltr">${xml(n.sub)}</text>` : "",
            "</g>");
    }
    out.push("</svg>");
    return out.join("\n");
}

const DRAWIO_STYLE = (s, ignored) => `endArrow=none;html=1;rounded=1;strokeColor=${s.color};strokeWidth=${s.width || 2};`
    + (s.dash ? `dashed=1;dashPattern=${s.dash};` : "") + (ignored ? "opacity=45;" : "");

/** The view as a draw.io (diagrams.net) file: devices, boxes and links with their ports, editable there. */
export function toDrawio(placed, edges, groups, { title = "NGCorion topology" } = {}) {
    const cells = ['<mxCell id="0"/>', '<mxCell id="1" parent="0"/>'];
    let seq = 2;
    const ids = new Map();
    for (const g of groups) {
        cells.push(`<mxCell id="${seq++}" value="${xml(g.label)}" style="rounded=1;arcSize=6;dashed=1;fillColor=#eef2f7;strokeColor=#cbd5e1;verticalAlign=bottom;align=left;spacingLeft=10;fontStyle=1;fontColor=#475569;" vertex="1" parent="1"><mxGeometry x="${g.x}" y="${g.y}" width="${g.w}" height="${g.h}" as="geometry"/></mxCell>`);
    }
    for (const n of placed) {
        const id = seq++;
        ids.set(n.id, id);
        const label = n.sub ? `${xml(n.name)}&lt;br&gt;&lt;font style=&quot;font-size:10px&quot; color=&quot;#64748b&quot;&gt;${xml(n.sub)}&lt;/font&gt;` : xml(n.name);
        const style = `rounded=1;whiteSpace=wrap;html=1;fillColor=${n.kind === "ghost" ? "#f8fafc" : "#ffffff"};strokeColor=${n.silent ? "#d97706" : n.kind === "ghost" ? "#9ca3af" : "#94a3b8"};`
            + (n.kind === "ghost" ? "dashed=1;" : "") + (n.silent ? "strokeWidth=2;" : "");
        cells.push(`<mxCell id="${id}" value="${label}" style="${style}" vertex="1" parent="1"><mxGeometry x="${n.x}" y="${n.y}" width="${n.w || nodeWidth(n)}" height="${Math.min(n.h || NODE_H, 60)}" as="geometry"/></mxCell>`);
    }
    for (const e of edges) {
        const s = ids.get(e.source), t = ids.get(e.target);
        if (!s || !t) continue;
        const id = seq++;
        const st = EDGE_STYLE[e.status] || EDGE_STYLE.drawn;
        cells.push(`<mxCell id="${id}" value="${xml(e.label || "")}" style="${DRAWIO_STYLE(st, e.ignored)}" edge="1" parent="1" source="${s}" target="${t}"><mxGeometry relative="1" as="geometry"/></mxCell>`);
        const end = (text, x) => text && cells.push(`<mxCell id="${seq++}" value="${xml(text)}" style="edgeLabel;html=1;align=center;verticalAlign=middle;resizable=0;points=[];fontSize=9;fontFamily=Courier New;labelBackgroundColor=#ffffff;" vertex="1" connectable="0" parent="${id}"><mxGeometry x="${x}" relative="1" as="geometry"><mxPoint as="offset"/></mxGeometry></mxCell>`);
        end(e.sp, -0.75);
        end(e.tp, 0.75);
    }
    return `<mxfile host="NGCorion"><diagram name="${xml(title)}"><mxGraphModel grid="1" gridSize="10" guides="1" page="0"><root>${cells.join("")}</root></mxGraphModel></diagram></mxfile>`;
}
