/**
 * Topology canvas (React Flow): one view of the map (utils/topologyGraph.js buildView) - your map,
 * what the devices report, or both compared. Assets are nodes (external networks "c-<id>", unknown
 * neighbours "g-<neighbour id>" drawn hollow), links are edges with the port written at each end
 * and coloured by what they are; boxes group the devices of one location or zone.
 *
 * A node never dragged takes a layered place (the outside world and firewalls on top); a drag is
 * saved on your map and in Compare, never in Discovered, which always arranges itself.
 */
import { useEffect, useMemo, useCallback, useRef } from "react";
import {
    ReactFlow, Background, Controls, MiniMap, Panel, useNodesState, BaseEdge, getSmoothStepPath,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import DeviceNode from "../shared/DeviceNode.jsx";
import IconLegend from "../shared/IconLegend.jsx";
import { iconLabel } from "../shared/assetIcons.js";
import { defaultPortsForType, portKey } from "../../utils/devicePorts.js";
import { EDGE_STYLE, groupBoxes, place } from "../../utils/topologyGraph.js";

const isCloud = (nodeId) => String(nodeId).startsWith("c-");
const isGhost = (nodeId) => String(nodeId).startsWith("g-");
const cloudIdOf = (nodeId) => Number(String(nodeId).slice(2));

/** A link with its two ports written along it, next to each device. */
function PortedEdge({ id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, style, data, label,
    interactionWidth }) {
    const [path, labelX, labelY] = getSmoothStepPath({
        sourceX, sourceY, sourcePosition, targetX, targetY, targetPosition, borderRadius: 8,
    });
    const pid = `tp-${id}`;
    const portClass = `topo-port ${data?.status === "ports" ? "is-bad" : ""}`;
    return (
        <>
            <BaseEdge id={id} path={path} style={style} label={label} labelX={labelX} labelY={labelY}
                      labelStyle={{ fontSize: 10 }} labelBgPadding={[4, 2]} labelBgBorderRadius={4}
                      interactionWidth={interactionWidth} />
            <path id={pid} d={path} fill="none" stroke="none" />
            {data?.sp && (
                <text className={portClass} dy={-3}><textPath href={`#${pid}`} startOffset={10}>{data.sp}</textPath></text>
            )}
            {data?.tp && (
                <text className={portClass} dy={-3}>
                    <textPath href={`#${pid}`} startOffset="100%" textAnchor="end" style={{ textAnchor: "end" }}>
                        {data.tp}{" "}
                    </textPath>
                </text>
            )}
        </>
    );
}

/** A box around the devices of one location or zone, behind them. */
function GroupBox({ data }) {
    return <div className="topo-group"><span>{data.label}</span></div>;
}

const NODE_TYPES = { device: DeviceNode, group: GroupBox };
const EDGE_TYPES = { ported: PortedEdge };

export function TopologyCanvas({
    model, view, groupBy = "", arrangeSeq = 0, selectedKey = null, exportRef,
    onConnect, onEdgeClick, onNodeDragStop, onConnectCloud, onCloudClick, onCloudLinkClick, onCloudDragStop,
    onArranged, onItemClick,
}) {
    const [flowNodes, setFlowNodes, onNodesChange] = useNodesState([]);
    const lastArrange = useRef(arrangeSeq);
    const flow = useRef(null);
    const lastFit = useRef("");

    // Rebuilt when what is shown changes shape (a node added or removed, another view, a cloud renamed);
    // a drag only moves the node locally and is saved on drop.
    const shape = `${view}|${groupBy}|${model.nodes.map((nd) => `${nd.id}:${nd.name}:${nd.icon}:${nd.silent ? 1 : 0}`).join(",")}`;
    useEffect(() => {
        const all = arrangeSeq !== lastArrange.current || view === "found";
        lastArrange.current = arrangeSeq;
        const pos = place(model, { all, groupBy });
        setFlowNodes(model.nodes.map((nd) => ({
            id: nd.id,
            type: "device",
            position: pos[nd.id] || { x: 0, y: 0 },
            className: [nd.silent ? "topo-node-silent" : "", nd.kind === "ghost" ? "topo-node-ghost" : ""].join(" ").trim() || undefined,
            data: {
                model: nd,
                label: nd.name,
                icon: nd.icon,
                typeName: nd.kind === "cloud" ? iconLabel(nd.icon) : nd.typeName,
                subtitle: nd.sub || undefined,
                badge: nd.badge || undefined,
                portCount: nd.portCount,
                ports: nd.ports || undefined,
                planned: nd.kind === "ghost",
                showPortHandles: nd.kind === "asset",
            },
        })));
        // a new view or a new arrangement is shown whole
        const fitKey = `${view}|${groupBy}|${arrangeSeq}`;
        if (fitKey !== lastFit.current) {
            lastFit.current = fitKey;
            requestAnimationFrame(() => requestAnimationFrame(() => flow.current?.fitView({ padding: 0.12, duration: 200 })));
        }
        if (all && view !== "found" && arrangeSeq) {
            onArranged?.(model.nodes.filter((nd) => nd.kind !== "ghost").map((nd) => ({ id: nd.id, ...pos[nd.id] })));
        }
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [shape, arrangeSeq]);

    // The ports each node draws: the device's real ones when the NOC polls it, else its catalog. A link
    // anchors on the same port (also spelled long or short: "GigabitEthernet1/0/24" = "Gi1/0/24"), else
    // on the catalog port with the same number, else on the node's first handle.
    const handles = useMemo(() => {
        const out = {};
        for (const nd of model.nodes) {
            if (nd.kind !== "asset") continue;
            out[nd.id] = nd.ports?.length ? nd.ports : defaultPortsForType(nd.typeName || nd.icon, nd.portCount);
        }
        return out;
    }, [model.nodes]);
    const handleOf = useCallback((nodeId, port) => {
        const ports = handles[nodeId] || [];
        if (!port || !ports.length) return undefined;
        if (ports.includes(port)) return port;
        const key = portKey(port);
        const same = ports.find((p) => portKey(p) === key);
        if (same) return same;
        const num = /(\d+)$/.exec(port)?.[1];
        return num ? ports.find((p) => /(\d+)$/.exec(p)?.[1] === num) : undefined;
    }, [handles]);

    const selected = selectedKey ? model.edges.find((e) => e.key === selectedKey || e.id === selectedKey) : null;
    // a difference picked in the list is brought into view
    const selectedEnds = selected ? `${selected.source}|${selected.target}` : "";
    useEffect(() => {
        if (!selectedEnds) return;
        const [s, t] = selectedEnds.split("|");
        flow.current?.fitView({ nodes: [{ id: s }, { id: t }], padding: 0.5, maxZoom: 1.1, duration: 300 });
    }, [selectedEnds]);
    const flowEdges = useMemo(() => model.edges.map((e) => {
        const s = EDGE_STYLE[e.status] || EDGE_STYLE.drawn;
        const hit = selected && selected.id === e.id;
        const dim = selected && !hit;
        return {
            id: e.id,
            source: e.source,
            target: e.target,
            sourceHandle: handleOf(e.source, e.sp),
            targetHandle: handleOf(e.target, e.tp),
            label: e.label,
            type: "ported",
            zIndex: hit ? 10 : 0,
            style: {
                stroke: s.color,
                strokeWidth: (s.width || 2) + (hit ? 2 : 0),
                strokeDasharray: s.dash,
                opacity: dim ? 0.18 : e.ignored ? 0.4 : e.link?.status === "down" || e.cloudLink?.status === "down" ? 0.4 : 1,
            },
            data: { edge: e, sp: e.sp, tp: e.tp, status: e.status },
        };
    }), [model.edges, handleOf, selected]);

    // Boxes follow the devices as they are dragged.
    const groups = useMemo(() => {
        const placed = flowNodes.map((fn) => ({ ...fn.data.model, x: fn.position.x, y: fn.position.y,
            w: fn.measured?.width, h: fn.measured?.height }));
        return groupBoxes(placed, groupBy);
    }, [flowNodes, groupBy]);
    const shown = useMemo(() => {
        const ends = selected ? new Set([selected.source, selected.target]) : null;
        const boxes = groups.map((g) => ({
            id: g.id, type: "group", position: { x: g.x, y: g.y }, data: { label: g.label },
            // sized here, never measured: React Flow keeps a node it has not measured hidden
            width: g.w, height: g.h, measured: { width: g.w, height: g.h },
            style: { width: g.w, height: g.h, pointerEvents: "none" }, draggable: false, selectable: false,
            focusable: false, zIndex: -1,
        }));
        const nodes = ends ? flowNodes.map((fn) => (ends.has(fn.id) ? fn
            : { ...fn, className: `${fn.className || ""} topo-node-dim`.trim() })) : flowNodes;
        return boxes.concat(nodes);
    }, [groups, flowNodes, selected]);

    useEffect(() => {
        if (!exportRef) return;
        exportRef.current = () => ({
            nodes: flowNodes.map((fn) => ({ ...fn.data.model, x: fn.position.x, y: fn.position.y,
                w: fn.measured?.width, h: fn.measured?.height })),
            edges: model.edges,
            groups,
        });
    }, [exportRef, flowNodes, model.edges, groups]);

    const handleConnect = useCallback((connection) => {
        if (view === "found") return;                          // nobody draws the discovered view
        const [src, dst] = [connection.source, connection.target];
        if (isGhost(src) || isGhost(dst)) return;
        if (isCloud(src) || isCloud(dst)) {
            if (isCloud(src) && isCloud(dst)) return;           // two external networks: nothing to draw
            const device = isCloud(src) ? dst : src;
            onConnectCloud?.({
                cloud_id: cloudIdOf(isCloud(src) ? src : dst),
                asset_id: Number(device),
                interface: (isCloud(src) ? connection.targetHandle : connection.sourceHandle) || null,
            });
            return;
        }
        onConnect?.({
            source_asset_id: Number(src),
            destination_asset_id: Number(dst),
            source_interface: connection.sourceHandle || null,
            destination_interface: connection.targetHandle || null,
        });
    }, [onConnect, onConnectCloud, view]);

    const handleEdgeClick = useCallback((_event, edge) => {
        const e = edge.data.edge;
        if (e.key && view !== "mine") onItemClick?.(e.key);
        else if (e.cloudLink) onCloudLinkClick?.(e.cloudLink);
        else if (e.link) onEdgeClick?.(e.link);
        else onItemClick?.(null);
    }, [onEdgeClick, onCloudLinkClick, onItemClick, view]);

    const handleNodeClick = useCallback((_event, node) => {
        if (isCloud(node.id)) onCloudClick?.(cloudIdOf(node.id));
    }, [onCloudClick]);

    const handleNodeDragStop = useCallback((_event, node) => {
        if (view === "found" || isGhost(node.id)) return;
        if (isCloud(node.id)) onCloudDragStop?.(cloudIdOf(node.id), node.position.x, node.position.y);
        else onNodeDragStop?.(Number(node.id), node.position.x, node.position.y);
    }, [onNodeDragStop, onCloudDragStop, view]);

    return (
        <div style={{ width: "100%", height: "100%" }} className={`topo-canvas topo-view-${view}`}>
            <ReactFlow
                nodes={shown}
                edges={flowEdges}
                nodeTypes={NODE_TYPES}
                edgeTypes={EDGE_TYPES}
                onNodesChange={onNodesChange}
                onNodeDragStop={handleNodeDragStop}
                onConnect={handleConnect}
                onEdgeClick={handleEdgeClick}
                onNodeClick={handleNodeClick}
                onPaneClick={() => onItemClick?.(null)}
                nodesConnectable={view !== "found"}
                onInit={(instance) => { flow.current = instance; }}
                fitView
                minZoom={0.1}
                proOptions={{ hideAttribution: true }}
            >
                <Background gap={20} color="#e5e7eb" />
                <Controls />
                <MiniMap pannable zoomable style={{ background: "#f9fafb" }} />
                <Panel position="top-left">
                    <IconLegend />
                </Panel>
            </ReactFlow>
        </div>
    );
}

export default TopologyCanvas;
