/**
 * Asset scope of a user: which assets this operator may work on.
 *
 * Permissions decide what a user may do; this panel decides where. The list
 * below is what the administrator hands over - a single asset, a static group,
 * a zone, a location or an owner - plus a network range for discovery. The
 * count is shown before anything is saved (a live preview), because a rule such
 * as "this zone" can cover far more assets than expected.
 *
 * A dynamic group is deliberately not offered: it would add assets to the
 * operator's reach on its own as they match its rules.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import api from "../../config/api";
import { t } from "../../i18n";

const styles = {
    wrap: { display: "flex", flexDirection: "column", gap: "14px" },
    banner: {
        display: "flex", alignItems: "center", gap: "12px", padding: "12px 14px",
        borderRadius: "10px", fontSize: "13px", lineHeight: 1.7,
    },
    modeRow: { display: "flex", gap: "8px", flexWrap: "wrap" },
    modeBtn: {
        padding: "7px 14px", borderRadius: "8px", border: "1px solid #cbd5e1",
        background: "#fff", cursor: "pointer", fontSize: "13px", color: "#334155",
    },
    modeBtnOn: {
        padding: "7px 14px", borderRadius: "8px", border: "1px solid #1d4ed8",
        background: "#eff6ff", cursor: "pointer", fontSize: "13px", color: "#1d4ed8", fontWeight: 600,
    },
    section: {
        border: "1px solid #e6ebf3", borderRadius: "12px", padding: "14px",
        display: "flex", flexDirection: "column", gap: "10px",
    },
    label: { fontSize: "12px", color: "#64748b", fontWeight: 600 },
    input: {
        padding: "8px 10px", borderRadius: "8px", border: "1px solid #cbd5e1",
        fontSize: "13px", width: "100%", boxSizing: "border-box",
    },
    row: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" },
    btn: {
        padding: "8px 14px", borderRadius: "8px", border: "none", background: "#1d4ed8",
        color: "#fff", cursor: "pointer", fontSize: "13px", fontWeight: 600,
    },
    btnGhost: {
        padding: "6px 10px", borderRadius: "8px", border: "1px solid #e2e8f0",
        background: "#fff", cursor: "pointer", fontSize: "12px", color: "#475569",
    },
    list: { display: "flex", flexDirection: "column", gap: "6px" },
    item: {
        display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px",
        padding: "8px 10px", borderRadius: "8px", background: "#f8fafc", fontSize: "13px",
    },
    preview: { fontSize: "12px", color: "#334155", lineHeight: 1.7 },
    hint: { fontSize: "12px", color: "#64748b", lineHeight: 1.8 },
    err: { fontSize: "12px", color: "#b91c1c" },
};

const KIND_LABEL = {
    asset: "Asset",
    group: "Static group",
    zone: "Zone",
    location: "Location",
    owner: "Owner",
    network: "Network range",
};

const subjectText = (g) => {
    if (g.kind === "asset") return `#${g.asset_id}`;
    if (g.kind === "group") return `#${g.group_id}`;
    if (g.kind === "zone") return g.zone_name;
    if (g.kind === "location") return `#${g.location_id}`;
    if (g.kind === "owner") return `#${g.owner_id}`;
    if (g.kind === "network") return g.cidr;
    return "";
};

export const AssetScopePanel = ({ userId }) => {
    const [mode, setMode] = useState("all");
    const [grants, setGrants] = useState([]);
    const [count, setCount] = useState(0);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [busy, setBusy] = useState(false);

    // Add-rule form
    const [kind, setKind] = useState("asset");
    const [subject, setSubject] = useState("");
    const [choices, setChoices] = useState([]);
    const [assetQuery, setAssetQuery] = useState("");
    const [assetResults, setAssetResults] = useState([]);
    const [preview, setPreview] = useState(null);

    const fetchScope = useCallback(async () => {
        const res = await api.get(`/api/asset-scope/users/${userId}`);
        return res.data;
    }, [userId]);

    const applyScope = useCallback((data) => {
        setMode(data.mode);
        setGrants(data.grants || []);
        setCount(data.assets || 0);
        setError(null);
    }, []);

    // Re-read after a change; the initial read is the effect below, which keeps its
    // state updates in the promise callbacks rather than in the effect body.
    const reload = useCallback(async () => {
        try {
            applyScope(await fetchScope());
        } catch (e) {
            setError(e?.response?.data?.detail || t("Could not load the asset scope."));
        } finally {
            setLoading(false);
        }
    }, [applyScope, fetchScope]);

    useEffect(() => {
        let live = true;
        fetchScope()
            .then((data) => { if (live) applyScope(data); })
            .catch((e) => {
                if (live) setError(e?.response?.data?.detail || t("Could not load the asset scope."));
            })
            .finally(() => { if (live) setLoading(false); });
        return () => { live = false; };
    }, [fetchScope, applyScope]);

    // Choosing a subject clears the previous preview in the handler, not in an effect.
    const chooseSubject = (value) => { setSubject(value); setPreview(null); };

    // Options for the non-asset kinds.
    useEffect(() => {
        let live = true;
        const loadChoices = async () => {
            try {
                if (kind === "group") {
                    const r = await api.get("/api/asset-groups");
                    if (live) setChoices((r.data || []).filter((g) => g.kind === "static")
                        .map((g) => ({ value: String(g.id), label: g.name })));
                } else if (kind === "zone") {
                    const r = await api.get("/api/zones/");
                    if (live) setChoices((r.data || []).map((z) => ({ value: z.zone_name, label: z.zone_name })));
                } else if (kind === "location") {
                    const r = await api.get("/api/locations/");
                    if (live) setChoices((r.data || []).map((l) => ({ value: String(l.id), label: l.site_name })));
                } else if (kind === "owner") {
                    const r = await api.get("/api/owners/");
                    if (live) setChoices((r.data || []).map((o) => ({ value: String(o.id), label: o.full_name })));
                }
            } catch {
                if (live) setChoices([]);
            }
        };
        if (kind !== "asset" && kind !== "network") loadChoices();
        return () => { live = false; };
    }, [kind]);

    // Asset search (the global search, already permission-aware).
    const searchTimer = useRef(null);
    useEffect(() => {
        if (kind !== "asset" || assetQuery.trim().length < 2) return undefined;
        clearTimeout(searchTimer.current);
        searchTimer.current = setTimeout(async () => {
            try {
                const r = await api.get("/api/search", { params: { q: assetQuery.trim(), limit: 10 } });
                setAssetResults((r.data?.assets || []).map((a) => ({ id: a.id, name: a.title, detail: a.detail })));
            } catch {
                setAssetResults([]);
            }
        }, 250);
        return () => clearTimeout(searchTimer.current);
    }, [assetQuery, kind]);

    const extra = useMemo(() => {
        if (!subject) return [];
        if (kind === "asset") return [{ kind, asset_id: Number(subject) }];
        if (kind === "group") return [{ kind, group_id: Number(subject) }];
        if (kind === "zone") return [{ kind, zone_name: subject }];
        if (kind === "location") return [{ kind, location_id: Number(subject) }];
        if (kind === "owner") return [{ kind, owner_id: Number(subject) }];
        if (kind === "network") return [{ kind, cidr: subject }];
        return [];
    }, [kind, subject]);

    // Live preview of the rule about to be added.
    useEffect(() => {
        let live = true;
        if (!extra.length) return () => { live = false; };
        (async () => {
            try {
                const r = await api.post(`/api/asset-scope/users/${userId}/preview`, { extra });
                if (live) setPreview(r.data);
            } catch (e) {
                if (live) setPreview({ error: e?.response?.data?.detail || t("Could not preview this rule.") });
            }
        })();
        return () => { live = false; };
    }, [extra, userId]);

    const setModeTo = async (next) => {
        setBusy(true);
        try {
            const r = await api.put(`/api/asset-scope/users/${userId}/mode`, { mode: next });
            setMode(next);
            setCount(r.data.assets || 0);
            setError(null);
        } catch (e) {
            setError(e?.response?.data?.detail || t("Could not change the scope mode."));
        } finally {
            setBusy(false);
        }
    };

    const addRule = async () => {
        if (!extra.length) return;
        setBusy(true);
        try {
            await api.post(`/api/asset-scope/users/${userId}/grants`, extra[0]);
            setSubject("");
            setAssetQuery("");
            setAssetResults([]);
            await reload();
        } catch (e) {
            setError(e?.response?.data?.detail || t("Could not add this rule."));
        } finally {
            setBusy(false);
        }
    };

    const removeRule = async (id) => {
        setBusy(true);
        try {
            await api.delete(`/api/asset-scope/users/${userId}/grants/${id}`);
            await reload();
        } catch (e) {
            setError(e?.response?.data?.detail || t("Could not remove this rule."));
        } finally {
            setBusy(false);
        }
    };

    const rebuild = async () => {
        setBusy(true);
        try {
            const r = await api.post(`/api/asset-scope/users/${userId}/rebuild`);
            setCount(r.data.assets || 0);
            setError(null);
        } catch (e) {
            setError(e?.response?.data?.detail || t("Could not rebuild the scope."));
        } finally {
            setBusy(false);
        }
    };

    if (loading) return <div style={{ fontSize: "13px", color: "#64748b" }}>{t("Loading asset scope…")}</div>;

    return (
        <div style={styles.wrap}>
            <div style={{
                ...styles.banner,
                background: mode === "limited" ? "#fff7ed" : "#f0fdf4",
                border: `1px solid ${mode === "limited" ? "#fed7aa" : "#bbf7d0"}`,
            }}>
                <span style={{ fontSize: "18px" }}>{mode === "limited" ? "🔒" : "🌐"}</span>
                <div>
                    <strong>
                        {mode === "limited"
                            ? t("Limited: only the assets granted below")
                            : t("All assets: this user is not restricted")}
                    </strong>
                    {mode === "limited" && (
                        <div>{t("Assets currently in scope:")} <strong>{count}</strong></div>
                    )}
                </div>
            </div>

            <div style={styles.modeRow}>
                <button type="button" disabled={busy}
                        style={mode === "all" ? styles.modeBtnOn : styles.modeBtn}
                        onClick={() => mode !== "all" && setModeTo("all")}>
                    {t("All assets")}
                </button>
                <button type="button" disabled={busy}
                        style={mode === "limited" ? styles.modeBtnOn : styles.modeBtn}
                        onClick={() => mode !== "limited" && setModeTo("limited")}>
                    {t("Limited to granted assets")}
                </button>
                {mode === "limited" && (
                    <button type="button" disabled={busy} style={styles.btnGhost} onClick={rebuild}>
                        {t("Rebuild from the inventory")}
                    </button>
                )}
            </div>

            {error && <div style={styles.err}>{error}</div>}

            <div style={styles.section}>
                <div style={styles.label}>{t("Granted rules")}</div>
                {grants.length === 0 ? (
                    <div style={styles.hint}>{t("No rule yet.")}</div>
                ) : (
                    <div style={styles.list}>
                        {grants.map((g) => (
                            <div key={g.id} style={styles.item}>
                                <span>
                                    <strong>{t(KIND_LABEL[g.kind] || g.kind)}</strong>
                                    {" · "}{subjectText(g)}
                                    {g.note ? ` · ${g.note}` : ""}
                                    {g.expires_at ? ` · ${t("until")} ${g.expires_at.slice(0, 10)}` : ""}
                                </span>
                                <button type="button" style={styles.btnGhost} disabled={busy}
                                        onClick={() => removeRule(g.id)}>
                                    {t("Remove")}
                                </button>
                            </div>
                        ))}
                    </div>
                )}
            </div>

            <div style={styles.section}>
                <div style={styles.label}>{t("Add a rule")}</div>
                <div style={styles.row}>
                    <select style={{ ...styles.input, width: "auto" }} value={kind}
                            onChange={(e) => {
                                setKind(e.target.value);
                                setChoices([]);
                                setAssetResults([]);
                                setAssetQuery("");
                                chooseSubject("");
                            }}>
                        {Object.entries(KIND_LABEL).map(([k, label]) => (
                            <option key={k} value={k}>{t(label)}</option>
                        ))}
                    </select>

                    {kind === "asset" && (
                        <div style={{ flex: 1, minWidth: "220px" }}>
                            <input
                                style={styles.input}
                                placeholder={t("Search an asset by name, IP or hostname")}
                                value={assetQuery}
                                onChange={(e) => {
                                    setAssetQuery(e.target.value);
                                    if (e.target.value.trim().length < 2) setAssetResults([]);
                                    chooseSubject("");
                                }}
                            />
                            {assetResults.length > 0 && (
                                <div style={{ ...styles.list, marginTop: "6px" }}>
                                    {assetResults.map((a) => (
                                        <button key={a.id} type="button"
                                                style={{ ...styles.item, cursor: "pointer", textAlign: "inherit",
                                                         border: subject === String(a.id) ? "1px solid #1d4ed8" : "1px solid transparent" }}
                                                onClick={() => chooseSubject(String(a.id))}>
                                            <span><strong>{a.name}</strong>{a.detail ? ` · ${a.detail}` : ""}</span>
                                        </button>
                                    ))}
                                </div>
                            )}
                        </div>
                    )}

                    {(kind === "group" || kind === "zone" || kind === "location" || kind === "owner") && (
                        <select style={{ ...styles.input, flex: 1, minWidth: "220px" }}
                                value={subject} onChange={(e) => chooseSubject(e.target.value)}>
                            <option value="">{t("Choose…")}</option>
                            {choices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                        </select>
                    )}

                    {kind === "network" && (
                        <input style={{ ...styles.input, flex: 1, minWidth: "220px" }}
                               placeholder="10.20.0.0/16" value={subject}
                               onChange={(e) => chooseSubject(e.target.value)} />
                    )}

                    <button type="button" style={styles.btn} disabled={busy || !extra.length}
                            onClick={addRule}>
                        {t("Add")}
                    </button>
                </div>

                {kind === "network" && (
                    <div style={styles.hint}>
                        {t("Discovery may scan only inside this range. It grants no assets by itself.")}
                    </div>
                )}
                {kind === "group" && (
                    <div style={styles.hint}>
                        {t("Only static groups are listed: a dynamic group would add assets on its own.")}
                    </div>
                )}

                {preview && !preview.error && (
                    <div style={styles.preview}>
                        {t("This rule covers")} <strong>{preview.by_grant?.[preview.by_grant.length - 1]?.assets ?? 0}</strong>{" "}
                        {t("assets; the whole scope would cover")} <strong>{preview.assets}</strong>.
                    </div>
                )}
                {preview?.error && <div style={styles.err}>{preview.error}</div>}
            </div>
        </div>
    );
};

export default AssetScopePanel;
