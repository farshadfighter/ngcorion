/**
 * Topology > Map, "Discovered" and "Compare": the side panel. What matches and what differs between
 * your map and what the devices report over LLDP/CDP (GET /api/topology/discovery/compare), every
 * difference with why and what to do about it (add to my map, correct the ports, remove from my map,
 * add as asset, give the device an SNMP credential, ignore), and which devices report at all.
 */
import { useState } from "react";
import { Link } from "react-router-dom";

import { n, t } from "../../i18n";
import { formatWhen } from "../../utils/dates.js";

const Mono = ({ children }) => <bdi dir="ltr" className="topo-mono">{children}</bdi>;

const KIND_PILL = {
    ok: t("Matches"),
    ports: t("Other ports"),
    drawn_only: t("Only on your map"),
    unverifiable: t("Cannot be checked"),
    found_only: t("Only discovered"),
    unknown: t("Unknown device"),
};

const REASON = {
    read_failed: t("Could not be read"),
    no_lldp: t("LLDP/CDP is off on the device"),
    not_read_yet: t("Not read yet"),
    no_credential: t("No SNMP credential"),
};

const statusOf = (item) => (item.kind === "drawn_only" && !item.verifiable ? "unverifiable" : item.kind);
// what to look at first: a cable that differs, then what is missing on either side, then what cannot be checked
const ORDER = { ports: 0, drawn_only: 1, found_only: 2, unknown: 3, unverifiable: 4 };
const byWeight = (a, b) => ORDER[statusOf(a)] - ORDER[statusOf(b)];

function Ports({ pair }) {
    const [a, b] = pair || [];
    if (!a && !b) return <span className="topo-muted">{t("no ports")}</span>;
    return <><Mono>{a || "?"}</Mono> ↔ <Mono>{b || "?"}</Mono></>;
}

function ItemText({ item, name }) {
    const kind = statusOf(item);
    if (kind === "found_only") {
        return (
            <>
                <p>{t("The devices report this link; it is not on your map.")}</p>
                <p className="topo-why">{t("Ports")}: <Ports pair={item.found} /></p>
            </>
        );
    }
    if (kind === "ports") {
        return (
            <>
                <p>{t("The same two devices, but other ports than drawn.")}</p>
                <p className="topo-why">{t("Your map")}: <Ports pair={item.drawn} /><br />{t("The devices")}: <Ports pair={item.found} /></p>
            </>
        );
    }
    if (kind === "drawn_only") {
        return (
            <>
                <p>{t("On your map, but neither device reports it.")}</p>
                <p className="topo-why">{t("Both devices report their neighbours, so the cable is unplugged or connected elsewhere.")}</p>
            </>
        );
    }
    if (kind === "unverifiable") {
        return (
            <>
                <p>{t("On your map; cannot be checked.")}</p>
                <p className="topo-why">{t("{{names}} does not report its neighbours, so this link can be neither confirmed nor denied.",
                    { names: item.silent.map(name).join("، ") })}</p>
            </>
        );
    }
    return (
        <>
            <p>{t("Unknown neighbour on {{device}}, port {{port}}.", { device: name(item.a), port: item.local_port })}</p>
            <p className="topo-why">
                {t("Not in the asset list.")}
                {item.remote_description && <> <span dir="auto">{item.remote_description.slice(0, 120)}</span></>}
                {item.remote_mgmt_ip && <> · <Mono>{item.remote_mgmt_ip}</Mono></>}
            </p>
        </>
    );
}

function ItemCard({ item, name, selected, canWrite, busy, onPick, onAct, onAddAsset }) {
    const kind = statusOf(item);
    const title = kind === "unknown"
        ? <><span dir="auto">{item.remote_name || item.remote_mgmt_ip || t("Neighbour without a name")}</span></>
        : <><span dir="auto">{name(item.a)}</span> ↔ <span dir="auto">{name(item.b)}</span></>;
    const act = (action, label, primary) => canWrite && (
        <button type="button" className={`topology-btn topology-btn-sm ${primary ? "topology-btn-primary" : ""}`} disabled={busy}
                onClick={(e) => { e.stopPropagation(); onAct(action, item); }}>{label}</button>
    );
    return (
        <li className={`topo-diff topo-diff-${kind} ${selected ? "is-selected" : ""} ${item.ignored ? "is-ignored" : ""}`}
            onClick={() => onPick(item.key)} data-key={item.key}>
            <div className="topo-diff-head">
                <b className="topo-diff-title">{title}</b>
                <span className={`topo-pill topo-pill-${kind}`}>{item.ignored ? t("Ignored") : KIND_PILL[kind]}</span>
            </div>
            <ItemText item={item} name={name} />
            <div className="topo-diff-acts">
                {item.ignored ? act("unignore", t("List again")) : (
                    <>
                        {kind === "found_only" && act("add", t("Add to my map"), true)}
                        {kind === "ports" && act("ports", t("Correct the ports on my map"), true)}
                        {kind === "drawn_only" && act("remove", t("Remove from my map"), true)}
                        {kind === "unverifiable" && item.silent.map((id) => (
                            <Link key={id} className="topology-btn topology-btn-sm" to={`/noc/hosts/${id}`} onClick={(e) => e.stopPropagation()}>
                                {t("SNMP credential for {{name}}", { name: name(id) })}
                            </Link>
                        ))}
                        {kind === "unknown" && canWrite && (
                            <button type="button" className="topology-btn topology-btn-sm topology-btn-primary" disabled={busy}
                                    onClick={(e) => { e.stopPropagation(); onAddAsset(item); }}>{t("Add as asset")}</button>
                        )}
                        {act("ignore", t("Ignore"))}
                    </>
                )}
            </div>
        </li>
    );
}

function Summary({ summary }) {
    const cards = [
        ["ok", summary.ok], ["ports", summary.ports], ["drawn_only", summary.drawn_only],
        ["unverifiable", summary.unverifiable], ["found_only", summary.found_only], ["unknown", summary.unknown],
    ];
    return (
        <section className="topo-side-sec">
            <h4>{t("Comparison")}</h4>
            <div className="topo-counts">
                {cards.map(([k, v]) => (
                    <div key={k} className={`topo-count topo-count-${k}`}><b>{n(v)}</b><span>{KIND_PILL[k]}</span></div>
                ))}
            </div>
            {summary.ignored > 0 && <p className="topo-muted">{t("{{value}} differences ignored.", { value: n(summary.ignored) })}</p>}
        </section>
    );
}

function Coverage({ coverage, name, missingCredential }) {
    const pct = coverage.sources ? Math.round((coverage.reporting / coverage.sources) * 100) : 0;
    const silent = coverage.silent.concat(missingCredential.map((id) => ({ asset_id: id, reason: "no_credential" })));
    return (
        <section className="topo-side-sec">
            <h4>{t("Discovery coverage")}</h4>
            <div className="topo-meter" role="img" aria-label={t("{{value}}%", { value: n(pct) })}><i style={{ width: `${pct}%` }} /></div>
            <p className="topo-muted">
                {coverage.sources
                    ? t("{{reporting}} of {{sources}} devices with an SNMP credential report their neighbours; the links of the others come only from your map.",
                        { reporting: n(coverage.reporting), sources: n(coverage.sources) })
                    : t("No device is read yet: give the routers and switches an SNMP credential (NOC → Hosts).")}
            </p>
            {silent.length > 0 && (
                <ul className="topo-silent">
                    {silent.map((s) => (
                        <li key={`${s.asset_id}-${s.reason}`}>
                            <Link to={`/noc/hosts/${s.asset_id}`} dir="auto">{name(s.asset_id)}</Link>
                            <span className="topo-pill topo-pill-drawn_only" title={s.error || undefined}>{REASON[s.reason] || s.reason}</span>
                        </li>
                    ))}
                </ul>
            )}
        </section>
    );
}

export function ComparePanel({ data, view, selectedKey, canWrite, busy, onPick, onAct, onAddAsset, onAddAll }) {
    const [show, setShow] = useState("open");
    const name = (id) => data.assets?.[id] ?? `#${id}`;
    const items = view === "found" ? data.items.filter((i) => i.kind === "unknown" || i.kind === "found_only") : data.items;
    const open = items.filter((i) => !i.ignored);
    const ignored = items.filter((i) => i.ignored);
    const list = (show === "open" ? open : ignored).slice().sort(byWeight);
    // devices on a drawn link that have no SNMP credential at all (not read, so not in coverage)
    const known = new Set(data.coverage.silent.map((s) => s.asset_id));
    const noCredential = [...new Set(data.items.filter((i) => i.kind === "drawn_only").flatMap((i) => i.silent))]
        .filter((id) => !known.has(id));
    const addable = open.filter((i) => i.kind === "found_only").length;

    return (
        <aside className="topology-panel topo-side" aria-label={t("Differences")}>
            <div className="topo-side-body">
                <Summary summary={data.summary} />
                <section className="topo-side-sec">
                    <div className="topo-side-row">
                        <h4>{t("Differences")}</h4>
                        <div className="topo-mini-tabs" role="tablist">
                            <button type="button" role="tab" aria-selected={show === "open"} className={show === "open" ? "is-on" : ""}
                                    onClick={() => setShow("open")}>{t("Open ({{value}})", { value: n(open.length) })}</button>
                            <button type="button" role="tab" aria-selected={show === "ignored"} className={show === "ignored" ? "is-on" : ""}
                                    onClick={() => setShow("ignored")}>{t("Ignored ({{value}})", { value: n(ignored.length) })}</button>
                        </div>
                    </div>
                    {show === "open" && addable > 1 && canWrite && (
                        <button type="button" className="topology-btn topology-btn-sm" disabled={busy} onClick={onAddAll}>
                            <i className="fa-solid fa-plus" /> {t("Add all {{value}} discovered links to my map", { value: n(addable) })}
                        </button>
                    )}
                    {list.length === 0 ? (
                        <p className="topo-muted">{show === "open"
                            ? (data.coverage.reporting ? t("No differences: your map and the devices agree.") : t("Nothing to compare until a device reports its neighbours."))
                            : t("Nothing ignored.")}</p>
                    ) : (
                        <>
                            <p className="topo-muted">{t("Click a difference to show it on the map.")}</p>
                            <ul className="topo-diffs">
                                {list.map((item) => (
                                    <ItemCard key={item.key} item={item} name={name} selected={item.key === selectedKey} canWrite={canWrite}
                                              busy={busy} onPick={onPick} onAct={onAct} onAddAsset={onAddAsset} />
                                ))}
                            </ul>
                        </>
                    )}
                </section>
                <Coverage coverage={data.coverage} name={name} missingCredential={noCredential} />
                {data.coverage.last_read_at && (
                    <p className="topo-muted topo-side-foot">{t("Last LLDP/CDP read {{when}}.", { when: formatWhen(data.coverage.last_read_at) })}</p>
                )}
            </div>
        </aside>
    );
}

export default ComparePanel;
