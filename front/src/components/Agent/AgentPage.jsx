/**
 * The inventory agent: the machines that report themselves, the one-time tokens
 * that enrol them, and what an unknown machine becomes.
 */
import { useEffect, useState } from "react";
import { useDispatch, useSelector } from "react-redux";
import {
    clearCreatedToken,
    clearMessages,
    createToken,
    deleteAgent,
    deleteToken,
    downloadAgent,
    fetchAgents,
    fetchDownloads,
    fetchSettings,
    fetchTokens,
    linkAgent,
    revokeAgent,
    saveSettings,
} from "../../store/agentSlice.jsx";
import { fetchAssetTypes } from "../../store/assetSlice.jsx";
import DiscoveryTabs from "../AutoDiscovery/DiscoveryTabs.jsx";
import { useModulePermissions } from "../../hooks/usePermission.js";
import { t, uiLocale } from "../../i18n";
import "../../assets/Vmware.css";

const when = (value) => (value ? new Date(value).toLocaleString(uiLocale()) : "—");

const AgentRow = ({ agent }) => {
    const dispatch = useDispatch();
    const [linkTo, setLinkTo] = useState("");
    // The server decides what "silent" means (app/modules/agent/router.py), so
    // the screen does not depend on the browser's clock.
    const stale = Boolean(agent.stale);

    return (
        <tr>
            <td>
                <div>{agent.name}</div>
                <div className="vmw-muted">{agent.hostname || agent.agent_uid}</div>
            </td>
            <td>
                {agent.asset_name
                    ? agent.asset_name
                    : (
                        <span className="vmw-warn-text">
                            {t("Not in the inventory")}
                        </span>
                    )}
            </td>
            <td>{agent.os_name || "—"}</td>
            <td>
                {agent.cpu_count ? `${agent.cpu_count} vCPU` : "—"}
                {agent.memory_mb ? ` / ${Math.round(agent.memory_mb / 1024)} GB` : ""}
            </td>
            <td>
                <span className={`vmw-status ${agent.status === "revoked" ? "failed" : stale ? "interrupted" : "ok"}`}>
                    {agent.status === "revoked" ? t("Revoked") : stale ? t("Silent") : t("Reporting")}
                </span>
                <div className="vmw-muted">{when(agent.last_seen_at)}</div>
            </td>
            <td className="vmw-actions">
                {!agent.asset_id && agent.status === "active" && (
                    <span className="vmw-link">
                        <input type="number" min={1} value={linkTo}
                               onChange={(e) => setLinkTo(e.target.value)}
                               placeholder={t("Asset id")} style={{ width: 110 }} />
                        <button type="button" className="bkm-btn" disabled={!linkTo}
                                onClick={() => dispatch(linkAgent({ id: agent.id, assetId: Number(linkTo) }))}>
                            {t("Link")}
                        </button>
                    </span>
                )}
                {agent.status === "active" ? (
                    <button type="button" className="bkm-btn"
                            onClick={() => {
                                if (window.confirm(t("Revoke this agent? Its key stops working immediately."))) {
                                    dispatch(revokeAgent({ id: agent.id }));
                                }
                            }}>
                        {t("Revoke")}
                    </button>
                ) : (
                    <button type="button" className="bkm-btn"
                            onClick={() => {
                                if (window.confirm(t("Remove this agent? Its asset stays in the inventory."))) {
                                    dispatch(deleteAgent(agent.id));
                                }
                            }}>
                        {t("Remove")}
                    </button>
                )}
            </td>
        </tr>
    );
};

export const AgentPage = () => {
    const dispatch = useDispatch();
    const { agents, tokens, downloads, settings, createdToken, error, successMessage,
        isLoading, isSaving } =
        useSelector((state) => state.agent);
    const { assetTypes } = useSelector((state) => state.assets);
    const permissions = useModulePermissions("agent");
    const canManageOrg = settings !== null && permissions.write;
    const [label, setLabel] = useState("");
    const [hours, setHours] = useState(24);
    // The form follows the saved settings until the operator changes it; keeping
    // the edit separate avoids copying server state into state inside an effect.
    const [autoCreateEdit, setAutoCreateEdit] = useState(null);
    const [assetTypeEdit, setAssetTypeEdit] = useState(null);
    const autoCreate = autoCreateEdit ?? Boolean(settings?.auto_create_assets);
    const assetType = assetTypeEdit ?? (settings?.default_asset_type_id
        ? String(settings.default_asset_type_id) : "");

    useEffect(() => {
        dispatch(fetchAgents());
        dispatch(fetchSettings());
        dispatch(fetchDownloads());
    }, [dispatch]);

    useEffect(() => {
        if (!canManageOrg) return;
        dispatch(fetchTokens());
        dispatch(fetchAssetTypes());
    }, [canManageOrg, dispatch]);

    useEffect(() => {
        if (!error && !successMessage) return;
        const timer = setTimeout(() => dispatch(clearMessages()), 6000);
        return () => clearTimeout(timer);
    }, [error, successMessage, dispatch]);

    const saveTheSettings = () => dispatch(saveSettings({
        auto_create_assets: autoCreate,
        default_asset_type_id: assetType ? Number(assetType) : 0,
    }));

    return (
        <div>
            <DiscoveryTabs />
            <div className="vmw-page">
                <header className="vmw-head">
                    <div>
                        <h1>{t("Inventory agent")}</h1>
                        <p className="vmw-muted">
                            {t("A small agent on each machine reports its addresses, listening ports and resources. It calls out to NGCorion; nothing has to be opened towards it.")}
                        </p>
                    </div>
                </header>

                {(error || successMessage) && (
                    <div className={`vmw-toast ${error ? "vmw-toast-error" : "vmw-toast-success"}`}>
                        {error || successMessage}
                    </div>
                )}

                <section className="vmw-section">
                    <h2>{t("Enrol a machine")}</h2>
                    {canManageOrg && (
                        <div className="vmw-toolbar">
                            <div className="vmw-bulk">
                                <input value={label} onChange={(e) => setLabel(e.target.value)}
                                       placeholder={t("Where this token goes (e.g. rack A)")} maxLength={200} />
                                <input type="number" min={1} max={720} value={hours}
                                       onChange={(e) => setHours(Number(e.target.value))} style={{ width: 90 }} />
                                <span className="vmw-muted">{t("hours")}</span>
                                <button type="button" className="bkm-btn bkm-btn-primary"
                                        onClick={() => dispatch(createToken({ label, hours }))}>
                                    {t("Create a token")}
                                </button>
                            </div>
                        </div>
                    )}

                    {canManageOrg && createdToken && (
                        <div className="vmw-toast vmw-toast-success">
                            <div>
                                <div>{t("Give this to the installer. It is shown once and never again.")}</div>
                                <code className="vmw-token">{createdToken.token}</code>
                            </div>
                            <button type="button" className="bkm-btn"
                                    onClick={() => dispatch(clearCreatedToken())}>
                                {t("Done")}
                            </button>
                        </div>
                    )}

                    <div className="vmw-inline-check" style={{ marginTop: 12, gap: 10 }}>
                        <strong>{t("The agent program")}</strong>
                        {downloads.length > 0 ? (
                            downloads.map((d) => (
                                <button key={d.platform} type="button" className="bkm-btn"
                                        onClick={() => dispatch(downloadAgent(d))}
                                        title={`SHA-256 ${d.sha256}`}>
                                    {d.platform === "windows"
                                        ? t("Download Windows installer")
                                        : t("Download Linux installer")}
                                </button>
                            ))
                        ) : (
                            <span className="vmw-muted">
                                {t("This installation does not carry the agent; build it from agent/ (see its README).")}
                            </span>
                        )}
                    </div>

                    {downloads.some(({ platform }) => platform === "windows") && (
                        <p className="vmw-muted">
                            {t("Run the Windows installer on the target machine. Enter the appliance address and a one-time token. Setup checks the connection before installing the service.")}
                        </p>
                    )}

                    {downloads.some(({ platform }) => platform === "linux") && (
                        <p className="vmw-muted">
                            {t("On Linux with systemd, make the installer executable and run the following command on the target machine:")}{" "}
                            <code dir="ltr">chmod +x ./ngcorion-agent &amp;&amp; sudo ./ngcorion-agent install</code>
                        </p>
                    )}

                    {canManageOrg && tokens.length > 0 && (
                        <div className="vmw-table-wrap">
                            <table className="vmw-table">
                                <thead>
                                    <tr>
                                        <th>{t("Label")}</th>
                                        <th>{t("Created")}</th>
                                        <th>{t("Expires")}</th>
                                        <th>{t("State")}</th>
                                        <th>{t("Actions")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {tokens.map((token) => (
                                        <tr key={token.id}>
                                            <td>{token.label || "—"}</td>
                                            <td>{when(token.created_at)}</td>
                                            <td>{when(token.expires_at)}</td>
                                            <td>
                                                {token.used_at ? t("Used")
                                                    : new Date(token.expires_at) < new Date() ? t("Expired")
                                                        : t("Unused")}
                                            </td>
                                            <td className="vmw-actions">
                                                <button type="button" className="bkm-btn"
                                                        onClick={() => dispatch(deleteToken(token.id))}>
                                                    {t("Delete")}
                                                </button>
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                </section>

                <section className="vmw-section">
                    <h2>{t("Machines")}</h2>
                    {isLoading && agents.length === 0 ? (
                        <div className="vmw-empty">{t("Loading…")}</div>
                    ) : agents.length === 0 ? (
                        <div className="vmw-empty">
                            {t("No agent has enrolled yet. Create a token and run the installer on a machine.")}
                        </div>
                    ) : (
                        <div className="vmw-table-wrap">
                            <table className="vmw-table">
                                <thead>
                                    <tr>
                                        <th>{t("Agent")}</th>
                                        <th>{t("Asset")}</th>
                                        <th>{t("Operating system")}</th>
                                        <th>{t("CPU / memory")}</th>
                                        <th>{t("Last report")}</th>
                                        <th>{t("Actions")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {agents.map((agent) => (
                                        <AgentRow key={agent.id} agent={agent} />
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                </section>

                {canManageOrg && (
                    <section className="vmw-section">
                        <h2>{t("A machine that is not in the inventory")}</h2>
                        <div className="vmw-toolbar">
                            <label className="vmw-inline-check">
                                <input type="checkbox" checked={autoCreate}
                                       onChange={(e) => setAutoCreateEdit(e.target.checked)} />
                                {t("Add it automatically")}
                            </label>
                            <div className="vmw-bulk">
                                <select value={assetType} onChange={(e) => setAssetTypeEdit(e.target.value)}
                                        disabled={!autoCreate}>
                                    <option value="">{t("Choose the asset type")}</option>
                                    {(assetTypes || []).map((type) => (
                                        <option key={type.id} value={type.id}>{type.type_name}</option>
                                    ))}
                                </select>
                                <button type="button" className="bkm-btn bkm-btn-primary"
                                        disabled={isSaving || (autoCreate && !assetType)}
                                        onClick={saveTheSettings}>
                                    {isSaving ? t("Saving…") : t("Save")}
                                </button>
                            </div>
                        </div>
                        <p className="vmw-muted">
                            {settings.unlimited
                                ? t("The license has no asset limit.")
                                : t("{{left}} more asset(s) fit in the license.", { left: settings.capacity_left ?? 0 })}
                        </p>
                    </section>
                )}
            </div>
        </div>
    );
};

export default AgentPage;
