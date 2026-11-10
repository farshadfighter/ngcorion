import { describe, expect, it } from "vitest";

import { buildView, groupBoxes, layered, place, toDrawio, toSvg } from "./topologyGraph.js";

const asset = (id, name, icon = "switch", extra = {}) => ({ id, name, icon, type_name: icon, pos_x: null, pos_y: null, ...extra });

const graph = {
    nodes: [
        asset(1, "edge-fw", "firewall", { site: "HQ" }),
        asset(2, "core-sw", "switch", { site: "HQ", interfaces: ["Gi1/0/1", "Gi1/0/24"] }),
        asset(3, "dist-sw", "switch", { site: "Branch", zone: "Internal" }),
        asset(4, "lonely-srv", "server"),
    ],
    links: [
        { id: 10, source_asset_id: 1, destination_asset_id: 2, source_interface: "port2", destination_interface: "Gi1/0/1", status: "active" },
        { id: 11, source_asset_id: 2, destination_asset_id: 3, source_interface: "Gi1/0/1", destination_interface: "Gi1/0/1", status: "active" },
        { id: 12, source_asset_id: 3, destination_asset_id: 4, status: "planned" },
    ],
    clouds: [{ id: 5, kind: "internet", label: "Internet", pos_x: null, pos_y: null }],
    cloudLinks: [{ id: 6, cloud_id: 5, asset_id: 1, interface: "port1", status: "active" }],
};

const compare = {
    summary: {}, assets: {},
    coverage: { sources: 3, reporting: 2, last_read_at: null, silent: [{ asset_id: 3, reason: "read_failed" }] },
    ok: [{ link_id: 10, a: 1, b: 2, found: ["port2", "Gi1/0/1"] }],
    items: [
        { key: "ports:11", kind: "ports", link_id: 11, a: 2, b: 3, drawn: ["Gi1/0/1", "Gi1/0/1"], found: ["Gi1/0/24", "Gi1/0/1"], ignored: false },
        { key: "found:1:|4:", kind: "found_only", a: 1, b: 4, found: ["port7", "eno1"], ignored: true },
        { key: "unknown:2:ap", kind: "unknown", a: 2, neighbor_id: 77, local_port: "Gi1/0/5", remote_name: "ap-lobby",
          remote_port: "eth0", guess_icon: "wireless", ignored: false },
    ],
    found: [{ key: "found:1:port2|2:gi1/0/1", a: 1, b: 2, ports: ["port2", "Gi1/0/1"] },
        { key: "found:1:|4:", a: 1, b: 4, ports: ["port7", "eno1"] }],
};

describe("the three views", () => {
    it("your map is what is drawn, with the external networks", () => {
        const m = buildView("mine", graph, compare);
        expect(m.nodes.map((n) => n.id)).toEqual(["1", "2", "3", "4", "c-5"]);
        expect(m.edges.map((e) => [e.id, e.status])).toEqual([["10", "drawn"], ["11", "drawn"], ["12", "planned"], ["cl-6", "external"]]);
        expect(m.nodes.some((n) => n.silent)).toBe(false);
    });

    it("discovered is only what the devices report, unknown neighbours as ghosts", () => {
        const m = buildView("found", graph, compare);
        expect(m.nodes.map((n) => n.id).sort()).toEqual(["1", "2", "3", "4", "g-77"]);
        expect(m.nodes.find((n) => n.id === "3").silent).toBe(true);
        expect(m.edges.map((e) => e.status)).toEqual(["found", "found", "ghost"]);
        const ghost = m.edges.find((e) => e.status === "ghost");
        expect([ghost.source, ghost.target, ghost.sp, ghost.tp]).toEqual(["2", "g-77", "Gi1/0/5", "eth0"]);
    });

    it("compare colours each drawn link by what the devices say", () => {
        const m = buildView("compare", graph, compare);
        const by = Object.fromEntries(m.edges.map((e) => [e.id, e]));
        expect(by["10"].status).toBe("ok");
        expect(by["11"].status).toBe("ports");
        expect([by["11"].sp, by["11"].tp]).toEqual(["Gi1/0/24", "Gi1/0/1"]);        // what the devices report
        expect(by["12"].status).toBe("planned");                                   // not compared
        expect(by["found:1:|4:"].status).toBe("found_only");
        expect(by["found:1:|4:"].ignored).toBe(true);
        expect(by["u-77"].status).toBe("ghost");
    });

    it("compare without an answer yet is your map", () => {
        expect(buildView("compare", graph, null).edges.map((e) => e.status)).toEqual(["drawn", "drawn", "planned", "external"]);
    });
});

describe("layout", () => {
    it("puts the outside world and the firewall on top, each device a layer below", () => {
        const m = buildView("mine", graph, compare);
        const pos = layered(m.nodes, m.edges);
        expect(pos["c-5"].y).toBe(0);
        expect(pos["1"].y).toBeGreaterThan(pos["c-5"].y);
        expect(pos["2"].y).toBeGreaterThan(pos["1"].y);
        expect(pos["3"].y).toBeGreaterThan(pos["2"].y);
        expect(pos["4"].y).toBeGreaterThan(pos["3"].y);
    });

    it("keeps places dragged by hand and lays out the rest below them", () => {
        const dragged = { ...graph, nodes: graph.nodes.map((n) => (n.id === 1 ? { ...n, pos_x: 500, pos_y: 40 } : n)) };
        const m = buildView("mine", dragged, compare);
        const pos = place(m);
        expect(pos["1"]).toEqual({ x: 500, y: 40 });
        for (const id of ["2", "3", "4", "c-5"]) expect(pos[id].y).toBeGreaterThan(40);
        const all = place(m, { all: true });
        expect(all["1"]).not.toEqual({ x: 500, y: 40 });
    });

    it("puts a ghost under the device it hangs off", () => {
        const m = buildView("found", graph, compare);
        const pos = place(m, { all: true });
        expect(pos["g-77"].y).toBeGreaterThan(pos["2"].y);
    });

    it("never lets two devices of one layer overlap", () => {
        const many = { nodes: [asset(1, "fw", "firewall")].concat(Array.from({ length: 12 }, (_, i) => asset(i + 2, `sw-${i}`))),
            links: Array.from({ length: 12 }, (_, i) => ({ id: i + 100, source_asset_id: 1, destination_asset_id: i + 2 })) };
        const m = buildView("mine", many, null);
        const pos = layered(m.nodes, m.edges);
        const xs = m.nodes.filter((n) => n.id !== "1").map((n) => pos[n.id].x).sort((a, b) => a - b);
        for (let i = 1; i < xs.length; i++) expect(xs[i] - xs[i - 1]).toBeGreaterThanOrEqual(112);
    });
});

describe("boxes and exports", () => {
    const m = buildView("compare", graph, compare);
    const pos = place(m, { all: true, groupBy: "site" });
    const placed = m.nodes.map((n) => ({ ...n, ...pos[n.id] }));

    it("draws one box per location around its devices", () => {
        const boxes = groupBoxes(placed, "site");
        expect(boxes.map((b) => b.label).sort()).toEqual(["Branch", "HQ"]);
        const hq = boxes.find((b) => b.label === "HQ");
        for (const id of ["1", "2"]) {
            const n = placed.find((x) => x.id === id);
            expect(n.x).toBeGreaterThan(hq.x);
            expect(n.y).toBeGreaterThan(hq.y);
        }
        expect(groupBoxes(placed, "zone").map((b) => b.label)).toEqual(["Internal"]);
        expect(groupBoxes(placed, "")).toEqual([]);
    });

    it("exports an SVG with devices, ports and escaped names", () => {
        const svg = toSvg(placed.map((n) => (n.id === "4" ? { ...n, name: "srv <&>" } : n)), m.edges, groupBoxes(placed, "site"), { title: "Map" });
        expect(svg.startsWith("<svg")).toBe(true);
        expect(svg).toContain("srv &lt;&amp;&gt;");
        expect(svg).toContain(">Gi1/0/24<");
        expect(svg).toContain("#dc2626");                                            // the port mismatch
        expect(new DOMParser().parseFromString(svg, "image/svg+xml").querySelector("parsererror")).toBeNull();
    });

    it("exports a draw.io file draw.io can read", () => {
        const file = toDrawio(placed, m.edges, groupBoxes(placed, "site"), { title: "Map" });
        const doc = new DOMParser().parseFromString(file, "application/xml");
        expect(doc.querySelector("parsererror")).toBeNull();
        const cells = [...doc.querySelectorAll("mxCell")];
        expect(cells.filter((c) => c.getAttribute("edge") === "1")).toHaveLength(m.edges.length);
        expect(cells.some((c) => c.getAttribute("value") === "Gi1/0/24")).toBe(true);    // a port at a link's end
        for (const e of cells.filter((c) => c.getAttribute("edge") === "1")) {
            expect(cells.some((c) => c.getAttribute("id") === e.getAttribute("source"))).toBe(true);
        }
    });
});
