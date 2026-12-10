import { useEffect, useMemo, useState } from "react";
import api from "../../config/api.js";
import AssetIcon from "./AssetIcon.jsx";
import "../../assets/TargetPicker.css";
import { t as tr, n } from "../../i18n";
import { tx } from "../../i18n/tx";
import { tb } from "../../i18n/backendText";
import { isLinuxRole, isWindowsRole } from "../Hardening/hardeningCredentials";

// How an asset's detected family relates to the chosen target. A domain
// controller is still a Windows Server, and any Windows Server may carry a
// Windows role the inventory does not show; the same holds for a Docker host
// and Linux.
const familyRelation = (assetFamily, targetFamily, provided = []) => {
    // What the operator recorded on the asset is the answer, whatever the free text says.
    if ((provided || []).includes(targetFamily)) return "same";
    if (assetFamily === targetFamily) return "same";
    if (targetFamily === "windows" && isWindowsRole(assetFamily)) return "same";
    if (isWindowsRole(targetFamily) && (assetFamily === "windows" || isWindowsRole(assetFamily))) return "host";
    if (targetFamily === "linux" && isLinuxRole(assetFamily)) return "same";
    if (isLinuxRole(targetFamily) && assetFamily === "linux") return "host";
    return "other";
};

/**
 * "What do you want to audit / harden, and on which asset?"
 *
 * Shared by the Auditing and Hardening forms. The list of targets comes from
 * the server (GET /api/targets/catalog, app/core/target_catalog.py), so a new
 * audit/hardening module shows up here without frontend changes.
 *
 *   1. a target - from the categories rail, a search, or "In my inventory"
 *      (default: what this inventory actually has, most assets first)
 *   2. a version, when the target has them (linux-ubuntu-22, mssql-2019, ...)
 *   3. an asset - assets on the chosen version first; others stay selectable
 *
 * Controlled: `deviceType` / `assetId` live in the parent form, changes go out
 * through onChange(patch, asset). `patch` holds device_type and/or asset_id;
 * `asset` is the chosen asset object (or null).
 */

// Category colours (presentation only - the server sends ids and labels).
const CATEGORY_COLORS = {
    network: "#1d4ed8",
    servers: "#334155",
    virtual: "#c2410c",
    platforms: "#0e7490",
    databases: "#6d28d9",
    web: "#7c3aed",
    services: "#be185d",
};
const INVENTORY = "inventory";
const ALL = "all";

const errorText = (e) => {
    const d = e?.response?.data?.detail;
    return typeof d === "string" ? d : tr("Could not load the list of supported targets.");
};

// The version with the most assets, so the common case needs no extra click.
const preferredDeviceType = (t) => {
    if (!t.versions.length) return t.device_type;
    return t.versions.reduce((best, v) => (v.asset_count > best.asset_count ? v : best), t.versions[0]).device_type;
};

const targetHas = (t, dt) => t.device_type === dt || t.versions.some((v) => v.device_type === dt);

export function TargetPicker({ mode = "audit", deviceType, assetId, onChange, errors = {} }) {
    const [catalog, setCatalog] = useState(null);
    const [loadError, setLoadError] = useState(null);
    const [query, setQuery] = useState("");
    const [category, setCategory] = useState(null); // null = default view
    const [assets, setAssets] = useState([]);
    const [assetsFor, setAssetsFor] = useState(null);
    const [assetQuery, setAssetQuery] = useState("");
    const [showOther, setShowOther] = useState(false);
    // The chosen target, by id. It cannot be derived from the device type alone: "Windows virtual
    // machine" and "Windows Server" share their versions, so the device type is the same for both.
    const [targetId, setTargetId] = useState(null);

    const targets = useMemo(() => catalog?.targets || [], [catalog]);
    const selected = targets.find((t) => t.id === targetId)
        || targets.find((t) => targetHas(t, deviceType)) || null;
    const version = selected?.versions.find((v) => v.device_type === deviceType) || null;

    useEffect(() => {
        let cancelled = false;
        api.get(`/api/targets/catalog?mode=${mode}`)
            .then((res) => {
                if (cancelled) return;
                setCatalog(res.data);
                // Nothing chosen yet: start on the target this inventory has most of.
                if (!deviceType) {
                    const targets = res.data.targets || [];
                    const first = [...targets].sort((a, b) => b.asset_count - a.asset_count)[0];
                    if (first) {
                        setTargetId(first.id);
                        onChange({ device_type: preferredDeviceType(first), asset_id: "" }, null);
                    }
                }
            })
            .catch((e) => { if (!cancelled) setLoadError(errorText(e)); });
        return () => { cancelled = true; };
        // Loaded once per mode; deviceType/onChange only seed the first pick.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [mode]);

    // A device type chosen elsewhere (a form restored with a run's settings): select the target that
    // offers it. The operating system's own target comes first, so it is the one restored.
    useEffect(() => {
        if (!catalog || !deviceType || targetId) return;
        const match = (catalog.targets || []).find((t) => targetHas(t, deviceType));
        if (match) setTargetId(match.id);
    }, [catalog, deviceType, targetId]);

    // Assets for the chosen family (the backend filters by device type and
    // keeps unknown-type assets, which go under "Other / unknown type"). A
    // virtual-machine target lists only the virtual machines.
    const scope = selected?.scope || "any";
    const assetsKey = deviceType ? `${deviceType}|${scope}` : null;
    useEffect(() => {
        if (!deviceType) return undefined;
        let cancelled = false;
        api.get("/api/assets/", {
            params: { device_type: deviceType, ...(scope === "virtual" ? { virtual: true } : {}) },
        })
            .then((res) => { if (!cancelled) { setAssets(res.data || []); setAssetsFor(assetsKey); } })
            .catch(() => { if (!cancelled) { setAssets([]); setAssetsFor(assetsKey); } });
        return () => { cancelled = true; };
    }, [deviceType, scope, assetsKey]);

    const inventoryTargets = useMemo(
        () => targets.filter((t) => t.asset_count > 0).sort((a, b) => b.asset_count - a.asset_count),
        [targets]
    );
    const view = category || (inventoryTargets.length ? INVENTORY : ALL);
    const categoryLabel = (id) => tb(catalog?.categories.find((c) => c.id === id)?.label) || id;

    const q = query.trim().toLowerCase();
    const shown = useMemo(() => {
        if (q) {
            // Word-start match: "sql" finds SQL Server, not MongoDB's "nosql".
            const terms = q.split(/\s+/);
            return targets.filter((t) => {
                const words = [t.label, t.description, tb(t.description), categoryLabel(t.category), ...t.keywords]
                    .join(" ").toLowerCase().split(/[^\p{L}\p{N}.]+/u);
                return terms.every((term) => words.some((w) => w.startsWith(term)));
            });
        }
        if (view === INVENTORY) return inventoryTargets;
        if (view === ALL) return targets;
        return targets.filter((t) => t.category === view);
        // categoryLabel only reads catalog, which `targets` already tracks.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [q, view, targets, inventoryTargets]);

    const rail = catalog ? [
        { id: INVENTORY, label: tr("In my inventory"), color: "#16a34a", count: inventoryTargets.length },
        { id: ALL, label: tr("All targets"), color: "#94a3b8", count: targets.length },
        ...catalog.categories.map((c, i) => ({
            id: c.id, label: tb(c.label), color: CATEGORY_COLORS[c.id] || "#6b7280",
            count: targets.filter((t) => t.category === c.id).length, divider: i === 0,
        })),
    ] : [];

    const listTitle = q
        ? tr("{{count}} results for \"{{query}}\"", { count: shown.length, query: query.trim() })
        : view === INVENTORY ? tr("Found in your inventory · most assets first")
        : view === ALL ? tr("All supported targets") : categoryLabel(view);

    // ── assets ──
    const loadingAssets = Boolean(deviceType) && assetsFor !== assetsKey;
    const aq = assetQuery.trim().toLowerCase();
    const visibleAssets = aq
        ? assets.filter((a) => `${a.asset_name} ${a.ip_address || ""}`.toLowerCase().includes(aq))
        : assets;
    const versionText = version ? `${version.group ? `${version.group} ` : ""}${version.label}` : "";
    const rank = { match: 0, unknown: 1, different: 2 };
    const matched = [];
    const other = [];
    visibleAssets.forEach((a) => {
        const relation = selected
            ? familyRelation(a.inferred_device_type, selected.family, a.provided_services)
            : "other";
        if (relation === "other") {
            other.push({ asset: a, state: "other", text: tr("Type not detected") });
            return;
        }
        if (relation === "host") {
            matched.push({ asset: a, state: "unknown", text: tr("Windows Server - role not detected") });
            return;
        }
        if (!selected.versions.length) {
            matched.push({ asset: a, state: "match", text: tr("Detected {{label}}", { label: tb(selected.label) }) });
        } else if (a.inferred_device_variant === deviceType) {
            matched.push({ asset: a, state: "match", text: tr("Matches {{versionText}}", { versionText }) });
        } else if (!a.inferred_device_variant) {
            matched.push({ asset: a, state: "unknown", text: tr("Version not detected") });
        } else {
            const v = selected.versions.find((x) => x.device_type === a.inferred_device_variant);
            matched.push({
                asset: a, state: "different",
                text: v ? `${v.group ? `${v.group} ` : ""}${v.label} detected` : tr("Different version"),
            });
        }
    });
    matched.sort((x, y) => rank[x.state] - rank[y.state]);
    const chosenAsset = assets.find((a) => String(a.id) === String(assetId)) || null;

    const pickTarget = (t) => {
        if (selected && t.id === selected.id) return;
        setTargetId(t.id);
        onChange({ device_type: preferredDeviceType(t), asset_id: "" }, null);
        setAssetQuery("");
        setShowOther(false);
    };
    // Same target, other version: the asset list is the same family, so the
    // asset stays - unless it is known to run a different version.
    const pickVersion = (v) => {
        const keep = chosenAsset && (!chosenAsset.inferred_device_variant
            || chosenAsset.inferred_device_variant === v.device_type);
        onChange({ device_type: v.device_type, ...(keep ? {} : { asset_id: "" }) }, keep ? chosenAsset : null);
    };
    // Picking an asset whose version is known selects that version too, so a
    // "detected" row is one click, not two.
    const pickAsset = (a) => {
        const variant = a.inferred_device_variant;
        const switchTo = selected && variant && variant !== deviceType
            && selected.versions.some((v) => v.device_type === variant) ? variant : null;
        onChange({ asset_id: String(a.id), ...(switchTo ? { device_type: switchTo } : {}) }, a);
    };

    if (loadError) return <div className="tp-error" role="alert">{loadError}</div>;
    if (!catalog) return <div className="tp-loading">{tr("Loading supported targets…")}</div>;

    const versionGroups = selected
        ? [...new Set(selected.versions.map((v) => v.group || ""))].map((g) => ({
            group: g, versions: selected.versions.filter((v) => (v.group || "") === g),
        }))
        : [];

    const assetRow = ({ asset: a, state, text }) => {
        const on = String(a.id) === String(assetId);
        return (
            <button type="button" key={a.id} role="radio" aria-checked={on}
                    className={`tp-asset ${on ? "on" : ""}`} onClick={() => pickAsset(a)}>
                <AssetIcon icon={a.resolved_icon} size={34} />
                <span className="tp-asset-text">
                    <span className="tp-asset-name">
                        {a.asset_name}
                        {a.is_virtual && <span className="tp-vm" title={tr("Virtual machine")}>{tr("VM")}</span>}
                    </span>
                    <span className="tp-asset-meta">
                        {a.ip_address || tr("No IP")}
                        {(a.os_name || a.os_version) && ` · ${[a.os_name, a.os_version].filter(Boolean).join(" ")}`}
                    </span>
                </span>
                <span className={`tp-match ${state}`}>{text}</span>
                <span className="tp-radio" aria-hidden="true"><span /></span>
            </button>
        );
    };

    return (
        <div className="target-picker">
            <section className="tp-section">
                <div className="tp-head">
                    <h3><span className="tp-num">1</span>{mode === "audit" ? tr("What do you want to audit?") : tr("What do you want to harden?")}</h3>
                    <span className="tp-muted">{tr("{{length}} supported targets", { length: targets.length })}</span>
                </div>
                <label className="tp-search">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                        <circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" />
                    </svg>
                    <input
                        type="search"
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                        placeholder={tr("Search - e.g. Linux, FortiGate, SQL")}
                        aria-label={tr("Search supported targets")}
                    />
                </label>

                <div className="tp-body">
                    <div className="tp-rail" role="tablist" aria-label={tr("Categories")}>
                        {rail.map((r) => (
                            <div key={r.id}>
                                {r.divider && <div className="tp-rail-divider" />}
                                <button type="button" role="tab" aria-selected={!q && view === r.id}
                                        className={`tp-rail-item ${!q && view === r.id ? "on" : ""}`}
                                        onClick={() => { setCategory(r.id); setQuery(""); }}>
                                    <span className="tp-swatch" style={{ background: r.color }} />
                                    <span className="tp-rail-label">{r.label}</span>
                                    <span className="tp-rail-count">{n(r.count)}</span>
                                </button>
                            </div>
                        ))}
                    </div>

                    <div className="tp-list">
                        <div className="tp-list-title">{listTitle}</div>
                        {shown.length === 0 ? (
                            <div className="tp-empty">
                                {q ? tr("Nothing matches \"{{trim}}\".", { trim: query.trim() }) : tr("No assets of a supported type in your inventory yet.")}
                                {" "}
                                <button type="button" className="tp-link" onClick={() => { setQuery(""); setCategory(ALL); }}>
                                    {tr("Show all targets")}
                                </button>
                            </div>
                        ) : (
                            <div className="tp-grid" role="radiogroup" aria-label={tr("Target")}>
                                {shown.map((t) => {
                                    const on = selected?.id === t.id;
                                    return (
                                        <button type="button" key={t.id} role="radio" aria-checked={on}
                                                className={`tp-card ${on ? "on" : ""}`} onClick={() => pickTarget(t)}>
                                            <AssetIcon icon={t.icon} size={40} color={CATEGORY_COLORS[t.category]}
                                                       monogram={t.monogram} title={t.label} />
                                            <span className="tp-card-text">
                                                <span className="tp-card-name">{tb(t.label)}</span>
                                                <span className="tp-card-sub">{tb(t.description)}</span>
                                                <span className={`tp-card-count ${t.asset_count ? "has" : ""}`}>
                                                    {t.asset_count ? tr("{{asset_count}} in inventory", { asset_count: t.asset_count }) : tr("No assets yet")}
                                                </span>
                                            </span>
                                        </button>
                                    );
                                })}
                            </div>
                        )}
                    </div>
                </div>

                {selected && (
                    <div className="tp-versions">
                        <span className="tp-versions-label">{tr("Version")}</span>
                        {selected.versions.length === 0 ? (
                            <span className="tp-muted tp-versions-none">
                                {selected.editions?.length
                                    ? tr("The host's release is detected when the audit runs: {{editions}}.", {
                                        editions: selected.editions.join(" · "),
                                    })
                                    : tr("No version to choose.")}
                            </span>
                        ) : (
                            <div className="tp-version-groups" role="radiogroup" aria-label={tr("Version")}>
                                {versionGroups.map((g) => (
                                    <div key={g.group || "v"} className="tp-version-group">
                                        {g.group && <span className="tp-version-group-label">{g.group}</span>}
                                        {g.versions.map((v) => (
                                            <button type="button" key={v.device_type} role="radio"
                                                    aria-checked={v.device_type === deviceType}
                                                    className={`tp-chip ${v.device_type === deviceType ? "on" : ""}`}
                                                    onClick={() => pickVersion(v)}>
                                                {v.label}
                                                {v.asset_count > 0 && <span className="tp-chip-count">{n(v.asset_count)}</span>}
                                            </button>
                                        ))}
                                    </div>
                                ))}
                            </div>
                        )}
                    </div>
                )}
                {errors.device_type && <span className="error-message">{errors.device_type}</span>}
            </section>

            <section className="tp-section tp-assets">
                <div className="tp-head">
                    <h3><span className="tp-num">2</span>{tr("Which asset?")}</h3>
                    {assets.length > 6 && (
                        <label className="tp-search small">
                            <input type="search" value={assetQuery} onChange={(e) => setAssetQuery(e.target.value)}
                                   placeholder={tr("Search name or IP")} aria-label={tr("Search assets")} />
                        </label>
                    )}
                </div>
                {loadingAssets ? (
                    <div className="tp-loading">{tr("Loading assets…")}</div>
                ) : matched.length === 0 && other.length === 0 ? (
                    <div className="tp-empty">
                        {selected?.scope === "virtual"
                            ? tr("No virtual machine in your inventory yet - add one under Asset Management, mark its asset type as virtual, or bring it in from a hypervisor under Auto Discovery.")
                            : tr("No {{target}} asset in your inventory yet - add it under Asset Management first.", { target: selected ? tb(selected.label) : "" })}
                    </div>
                ) : (
                    <div className="tp-asset-list" role="radiogroup" aria-label={tr("Asset")}>
                        {matched.map(assetRow)}
                        {other.length > 0 && (
                            <>
                                <button type="button" className="tp-other-toggle" aria-expanded={showOther}
                                        onClick={() => setShowOther((s) => !s)}>
                                    {showOther ? "▾" : "▸"} {" "}{tr("Other / unknown type ({{length}})", { length: other.length })}
                                </button>
                                {showOther && other.map(assetRow)}
                            </>
                        )}
                    </div>
                )}
                {errors.asset_id && <span className="error-message">{errors.asset_id}</span>}
            </section>

            {selected && (
                <div className="tp-summary" aria-live="polite">
                    <AssetIcon icon={selected.icon} size={36} color={CATEGORY_COLORS[selected.category]} monogram={selected.monogram} />
                    <div className="tp-summary-text">
                        <span>{(() => {
                            const target = <b>{tb(selected.label)}{version ? ` ${versionText}` : ""}</b>;
                            if (!chosenAsset) {
                                return mode === "audit"
                                    ? tx("You are auditing {{target}} - choose an asset", { target })
                                    : tx("You are hardening {{target}} - choose an asset", { target });
                            }
                            const values = { target, asset: <b>{chosenAsset.asset_name}</b>, ip: chosenAsset.ip_address || tr("no IP") };
                            return mode === "audit"
                                ? tx("You are auditing {{target}} on {{asset}} ({{ip}})", values)
                                : tx("You are hardening {{target}} on {{asset}} ({{ip}})", values);
                        })()}
                        </span>
                        <span className="tp-muted">{tr("Connects via {{connects_via}}", { connects_via: selected.connects_via })}</span>
                    </div>
                </div>
            )}
        </div>
    );
}

export default TargetPicker;
