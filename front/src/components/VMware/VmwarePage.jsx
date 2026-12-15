/**
 * VMware inventory sync.
 *
 * Two halves on one page, because they are one job: the connections a sync
 * reads from, and the virtual machines it found waiting for an operator to take
 * them into the inventory.
 */
import { Fragment, useEffect, useState } from "react";
import { useDispatch, useSelector } from "react-redux";
import {
    approveVm,
    bulkApproveVms,
    clearMessages,
    clearQueueFilters,
    createConnection,
    deleteConnection,
    fetchConnections,
    fetchFacets,
    fetchPending,
    rejectVm,
    setPendingStatus,
    setQueueFilter,
    syncConnection,
    testConnection,
    trustCertificate,
    updateConnection,
} from "../../store/vmwareSlice.jsx";
import { fetchAssetTypes } from "../../store/assetSlice.jsx";
import DiscoveryTabs from "../AutoDiscovery/DiscoveryTabs.jsx";
import Modal from "../shared/Modal.jsx";
import { t, uiLocale } from "../../i18n";
import "../../assets/Vmware.css";

// Bytes as the operator reads them on the vSphere screen: GB with one decimal
// while it is small, whole GB once it is large.
function gigabytes(bytes) {
    if (bytes === null || bytes === undefined || bytes === "") return "—";
    const gb = Number(bytes) / (1024 ** 3);
    if (!Number.isFinite(gb)) return "—";
    return `${gb >= 100 ? Math.round(gb) : gb.toFixed(1)} GB`;
}

// The three states vSphere reports for Tools, in the words an operator uses.
function toolsText(status) {
    switch (status) {
        case "guestToolsRunning": return t("Running");
        case "guestToolsNotRunning": return t("Not running");
        case "guestToolsExecutingScripts": return t("Executing scripts");
        case "guestToolsNotInstalled": return t("Not installed");
        default: return status || "—";
    }
}

const EMPTY_FORM = {
    name: "",
    kind: "vcenter",
    address: "",
    port: 443,
    username: "",
    password: "",
    verify_tls: false,
    enabled: true,
    sync_interval_minutes: 60,
    auto_approve: false,
    create_host_assets: false,
    default_asset_type_id: "",
    host_asset_type_id: "",
};

function ConnectionModal({ connection, assetTypes, onClose }) {
    const dispatch = useDispatch();
    const { isSaving } = useSelector((state) => state.vmware);
    const [form, setForm] = useState(() => connection
        ? {
            ...EMPTY_FORM,
            ...connection,
            password: "",
            default_asset_type_id: connection.default_asset_type_id ?? "",
            host_asset_type_id: connection.host_asset_type_id ?? "",
        }
        : EMPTY_FORM);

    const set = (field) => (event) => {
        const target = event.target;
        const value = target.type === "checkbox" ? target.checked : target.value;
        setForm((f) => ({ ...f, [field]: value }));
    };

    const submit = async (event) => {
        event.preventDefault();
        const payload = {
            ...form,
            port: Number(form.port) || 443,
            sync_interval_minutes: Number(form.sync_interval_minutes) || 0,
            default_asset_type_id: form.default_asset_type_id ? Number(form.default_asset_type_id) : null,
            host_asset_type_id: form.host_asset_type_id ? Number(form.host_asset_type_id) : null,
        };
        if (!payload.password) delete payload.password;
        const done = connection
            ? await dispatch(updateConnection({ id: connection.id, payload }))
            : await dispatch(createConnection(payload));
        if (!done.error) onClose();
    };

    return (
        <Modal
            title={connection ? t("Edit connection") : t("Add a vCenter or ESXi host")}
            onClose={onClose}
            onSubmit={submit}
            width="680px"
            footer={
                <>
                    <button type="button" className="ngc-btn ngc-btn-cancel" onClick={onClose}>{t("Cancel")}</button>
                    <button type="submit" className="ngc-btn ngc-btn-primary" disabled={isSaving}>
                        {isSaving ? t("Saving…") : t("Save")}
                    </button>
                </>
            }
        >
            <div className="ngc-grid-2">
                <label className="ngc-field">{t("Name")}
                    <input className="ngc-input" value={form.name} onChange={set("name")} required maxLength={100} />
                </label>

                <label className="ngc-field">{t("Type")}
                    <select className="ngc-select" value={form.kind} onChange={set("kind")}>
                        <option value="vcenter">{t("vCenter")}</option>
                        <option value="esxi">{t("ESXi host (not managed by a vCenter)")}</option>
                    </select>
                </label>

                <label className="ngc-field">{t("Address")}
                    <input className="ngc-input" value={form.address} onChange={set("address")} required
                           placeholder="vcenter.corp.local" />
                </label>

                <label className="ngc-field">{t("Port")}
                    <input className="ngc-input" type="number" value={form.port} onChange={set("port")} min={1} max={65535} />
                </label>

                <label className="ngc-field">{t("User name")}
                    <input className="ngc-input" value={form.username} onChange={set("username")} required
                           placeholder="svc-ngcorion@vsphere.local" />
                </label>

                <label className="ngc-field">{t("Password")}
                    <input className="ngc-input" type="password" value={form.password} onChange={set("password")}
                           required={!connection}
                           placeholder={connection ? t("Leave empty to keep the current one") : ""} />
                </label>
            </div>

            <label className="ngc-check">
                <input type="checkbox" checked={form.verify_tls} onChange={set("verify_tls")} />
                {t("Verify the certificate against the system's CAs")}
            </label>

            <div className="ngc-grid-2">
                <label className="ngc-field">{t("Sync every (minutes, 0 = only by hand)")}
                    <input className="ngc-input" type="number" value={form.sync_interval_minutes}
                           onChange={set("sync_interval_minutes")} min={0} max={10080} />
                </label>

                <label className="ngc-field">{t("Asset type for a virtual machine")}
                    <select className="ngc-select" value={form.default_asset_type_id} onChange={set("default_asset_type_id")}>
                        <option value="">{t("Choose the type on approval")}</option>
                        {assetTypes.map((type) => (
                            <option key={type.id} value={type.id}>{type.type_name}</option>
                        ))}
                    </select>
                </label>
            </div>

            <label className="ngc-check">
                <input type="checkbox" checked={form.auto_approve} onChange={set("auto_approve")} />
                {t("Add a new virtual machine without waiting for approval")}
            </label>

            <label className="ngc-check">
                <input type="checkbox" checked={form.create_host_assets}
                       onChange={set("create_host_assets")} />
                {t("Create the ESXi host's asset when it is not in the inventory")}
            </label>

            {form.create_host_assets && (
                <label className="ngc-field">{t("Asset type for an ESXi host")}
                    <select className="ngc-select" value={form.host_asset_type_id} onChange={set("host_asset_type_id")}>
                        <option value="">{t("Choose a type")}</option>
                        {assetTypes.filter((type) => !type.is_virtual).map((type) => (
                            <option key={type.id} value={type.id}>{type.type_name}</option>
                        ))}
                    </select>
                </label>
            )}
        </Modal>
    );
}

function ConnectionsTable({ onEdit }) {
    const dispatch = useDispatch();
    const { connections, isSyncing, lastTest } = useSelector((state) => state.vmware);

    const statusText = (connection) => {
        if (connection.syncing) return t("Syncing…");
        switch (connection.last_sync_status) {
            case "ok": return t("Synced");
            case "blocked": return t("Stopped: the license is full");
            case "failed": return t("Failed");
            case "interrupted": return t("Interrupted");
            default: return t("Never synced");
        }
    };

    if (!connections.length) {
        return <div className="vmw-empty">{t("No connection yet. Add the vCenter or ESXi host whose virtual machines you want in the inventory.")}</div>;
    }

    return (
        <div className="vmw-table-wrap">
            <table className="vmw-table">
                <thead>
                    <tr>
                        <th>{t("Name")}</th>
                        <th>{t("Type")}</th>
                        <th>{t("Address")}</th>
                        <th>{t("Last sync")}</th>
                        <th>{t("State")}</th>
                        <th>{t("Waiting")}</th>
                        <th>{t("Actions")}</th>
                    </tr>
                </thead>
                <tbody>
                    {connections.map((connection) => (
                        <tr key={connection.id}>
                            <td>{connection.name}</td>
                            <td>{connection.kind === "esxi" ? t("ESXi") : t("vCenter")}</td>
                            <td>{connection.address}:{connection.port}</td>
                            <td>{connection.last_sync_at
                                ? new Date(connection.last_sync_at).toLocaleString(uiLocale())
                                : "—"}</td>
                            <td>
                                <span className={`vmw-status ${connection.last_sync_status || "never"}`}>
                                    {statusText(connection)}
                                </span>
                                {connection.last_error && (
                                    <div className="vmw-error-text">{connection.last_error}</div>
                                )}
                                {!connection.enabled && <div className="vmw-muted">{t("Disabled")}</div>}
                            </td>
                            <td>{connection.pending_count || 0}</td>
                            <td className="vmw-actions">
                                <button type="button" className="bkm-btn"
                                        disabled={isSyncing}
                                        onClick={() => dispatch(syncConnection(connection.id))}>
                                    {connection.syncing ? t("Syncing…") : t("Sync now")}
                                </button>
                                <button type="button" className="bkm-btn"
                                        onClick={() => dispatch(testConnection(connection.id))}>
                                    {t("Test")}
                                </button>
                                <button type="button" className="bkm-btn" onClick={() => onEdit(connection)}>
                                    {t("Edit")}
                                </button>
                                <button type="button" className="bkm-btn"
                                        onClick={() => {
                                            if (window.confirm(t("Delete this connection? The assets it brought in are kept."))) {
                                                dispatch(deleteConnection(connection.id));
                                            }
                                        }}>
                                    {t("Delete")}
                                </button>
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>
            {lastTest && !lastTest.ok && (
                <div className="vmw-error-text">{lastTest.reason}</div>
            )}
        </div>
    );
}

function PendingQueue({ assetTypes }) {
    const dispatch = useDispatch();
    const { pending, pendingStatus, isLoading, queueFilters, facets } = useSelector((state) => state.vmware);
    const [selected, setSelected] = useState([]);
    const [typeForAll, setTypeForAll] = useState("");
    const [search, setSearch] = useState(queueFilters.q || "");
    // Which rows have their full record open. Kept by row id, so a refresh of the
    // queue does not reopen a row the operator closed.
    const [openDetails, setOpenDetails] = useState([]);

    useEffect(() => {
        dispatch(fetchPending({ status: pendingStatus, filters: queueFilters }));
    }, [dispatch, pendingStatus, queueFilters]);

    useEffect(() => {
        dispatch(fetchFacets(pendingStatus));
    }, [dispatch, pendingStatus]);

    // The search box waits for the typing to stop: a request per keystroke would
    // scan the queue on every letter.
    useEffect(() => {
        if (search === (queueFilters.q || "")) return undefined;
        const timer = setTimeout(() => dispatch(setQueueFilter({ name: "q", value: search })), 350);
        return () => clearTimeout(timer);
    }, [search, queueFilters.q, dispatch]);

    const filter = (name) => (event) => dispatch(setQueueFilter({ name, value: event.target.value }));
    const anyFilter = Object.values(queueFilters).some(Boolean);

    // Changing tab drops the ticks: they refer to rows the other tab does not show.
    const selectTab = (status) => {
        setSelected([]);
        dispatch(setPendingStatus(status));
    };

    const allSelected = pending.length > 0 && selected.length === pending.length;

    const toggle = (id) => setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));

    const approveOne = (row) => dispatch(approveVm({
        id: row.id,
        assetTypeId: typeForAll || undefined,
        hostAssetId: row.host_asset_id || undefined,
    }));

    const bulk = () => dispatch(bulkApproveVms({
        ids: selected,
        assetTypeId: typeForAll || undefined,
    }));

    return (
        <div>
            <div className="vmw-toolbar">
                <div className="vmw-tabs">
                    {["pending", "gone", "rejected", "approved"].map((status) => (
                        <button key={status} type="button"
                                className={`vmw-tab ${pendingStatus === status ? "active" : ""}`}
                                onClick={() => selectTab(status)}>
                            {status === "pending" ? t("Waiting")
                                : status === "gone" ? t("Gone")
                                : status === "rejected" ? t("Rejected") : t("Approved")}
                        </button>
                    ))}
                </div>
                <div className="vmw-bulk">
                    <select value={typeForAll} onChange={(e) => setTypeForAll(e.target.value)}>
                        <option value="">{t("Each one's own asset type")}</option>
                        {assetTypes.map((type) => (
                            <option key={type.id} value={type.id}>{type.type_name}</option>
                        ))}
                    </select>
                    <button type="button" className="bkm-btn bkm-btn-primary"
                            disabled={!selected.length} onClick={bulk}>
                        {t("Approve the selected ({{count}})", { count: selected.length })}
                    </button>
                </div>
            </div>

            <div className="vmw-filters">
                <input value={search} onChange={(e) => setSearch(e.target.value)}
                       placeholder={t("Name, hostname, address, host or guest OS")} />
                <select value={queueFilters.cluster} onChange={filter("cluster")}>
                    <option value="">{t("Every cluster")}</option>
                    {facets.clusters.map((f) => (
                        <option key={f.value} value={f.value}>{f.value} ({f.count})</option>
                    ))}
                </select>
                <select value={queueFilters.folder} onChange={filter("folder")}>
                    <option value="">{t("Every folder")}</option>
                    {facets.folders.map((f) => (
                        <option key={f.value} value={f.value}>{f.value} ({f.count})</option>
                    ))}
                </select>
                <select value={queueFilters.datacenter} onChange={filter("datacenter")}>
                    <option value="">{t("Every datacenter")}</option>
                    {facets.datacenters.map((f) => (
                        <option key={f.value} value={f.value}>{f.value} ({f.count})</option>
                    ))}
                </select>
                <select value={queueFilters.power_state} onChange={filter("power_state")}>
                    <option value="">{t("Any power state")}</option>
                    <option value="poweredOn">{t("On")}</option>
                    <option value="poweredOff">{t("Off")}</option>
                    <option value="suspended">{t("Suspended")}</option>
                </select>
                {anyFilter && (
                    <button type="button" className="bkm-btn"
                            onClick={() => { setSearch(""); dispatch(clearQueueFilters()); }}>
                        {t("Clear filters")}
                    </button>
                )}
            </div>

            {isLoading ? (
                <div className="vmw-empty">{t("Loading…")}</div>
            ) : pending.length === 0 ? (
                <div className="vmw-empty">
                    {pendingStatus === "pending"
                        ? t("Nothing is waiting. Run a sync to look for new virtual machines.")
                        : t("Nothing here.")}
                </div>
            ) : (
                <div className="vmw-table-wrap">
                    <table className="vmw-table">
                        <thead>
                            <tr>
                                <th>
                                    <input type="checkbox" checked={allSelected}
                                           onChange={() => setSelected(allSelected ? [] : pending.map((r) => r.id))} />
                                </th>
                                <th>{t("Virtual machine")}</th>
                                <th>{t("Power")}</th>
                                <th>{t("IP address")}</th>
                                <th>{t("Host")}</th>
                                <th>{t("Cluster")}</th>
                                <th>{t("Folder")}</th>
                                <th>{t("CPU / memory")}</th>
                                <th>{t("Guest OS")}</th>
                                <th>{t("Actions")}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {pending.map((row) => (
                                <Fragment key={row.id}>
                                <tr>
                                    <td>
                                        <input type="checkbox" checked={selected.includes(row.id)}
                                               onChange={() => toggle(row.id)} />
                                    </td>
                                    <td>
                                        <div>{row.name}</div>
                                        <div className="vmw-muted">{row.guest_hostname || row.connection_name}</div>
                                    </td>
                                    <td>{row.power_state === "poweredOn" ? t("On")
                                        : row.power_state === "poweredOff" ? t("Off")
                                        : row.power_state || "—"}</td>
                                    <td>{row.primary_ip || "—"}</td>
                                    <td>
                                        {row.host_asset_name || row.host_name || "—"}
                                        {row.host_name && !row.host_asset_id && (
                                            <div className="vmw-warn-text">
                                                {t("This host is not in the inventory")}
                                            </div>
                                        )}
                                    </td>
                                    <td>{row.cluster_name || "—"}</td>
                                    <td className="vmw-folder" title={row.folder_path || ""}>
                                        {row.folder_path || "—"}
                                    </td>
                                    <td>{row.num_cpu ? `${row.num_cpu} vCPU` : "—"}
                                        {row.memory_mb ? ` / ${Math.round(row.memory_mb / 1024)} GB` : ""}</td>
                                    <td>{row.guest_os || "—"}</td>
                                    <td className="vmw-actions">
                                        {pendingStatus === "pending" || pendingStatus === "gone" ? (
                                            <>
                                                <button type="button" className="bkm-btn bkm-btn-primary"
                                                        onClick={() => approveOne(row)}>
                                                    {t("Approve")}
                                                </button>
                                                <button type="button" className="bkm-btn"
                                                        onClick={() => dispatch(rejectVm({ id: row.id }))}>
                                                    {t("Reject")}
                                                </button>
                                            </>
                                        ) : (
                                            <span className="vmw-muted">
                                                {row.asset_id ? t("Asset #{{id}}", { id: row.asset_id }) : "—"}
                                            </span>
                                        )}
                                        <button type="button" className="bkm-btn"
                                                aria-expanded={openDetails.includes(row.id)}
                                                onClick={() => setOpenDetails((ids) => (
                                                    ids.includes(row.id)
                                                        ? ids.filter((id) => id !== row.id)
                                                        : [...ids, row.id]))}>
                                            {openDetails.includes(row.id) ? t("Hide details") : t("Details")}
                                        </button>
                                    </td>
                                </tr>
                                {openDetails.includes(row.id) && (
                                    <tr className="vmw-detail-row">
                                        <td colSpan={10}>
                                            <dl className="vmw-detail-grid">
                                                <div>
                                                    <dt>{t("Every address")}</dt>
                                                    <dd>{(row.data?.ips || []).join(", ") || "—"}</dd>
                                                </div>
                                                <div>
                                                    <dt>{t("MAC address")}</dt>
                                                    <dd>{row.mac_address || "—"}</dd>
                                                </div>
                                                <div>
                                                    <dt>{t("Datacenter")}</dt>
                                                    <dd>{row.datacenter || "—"}</dd>
                                                </div>
                                                <div>
                                                    <dt>{t("Folder path")}</dt>
                                                    <dd>{row.folder_path || "—"}</dd>
                                                </div>
                                                <div>
                                                    <dt>{t("Storage committed")}</dt>
                                                    <dd>{gigabytes(row.data?.disk_committed_bytes)}</dd>
                                                </div>
                                                <div>
                                                    <dt>{t("VMware Tools")}</dt>
                                                    <dd>{toolsText(row.data?.tools_status)}</dd>
                                                </div>
                                                <div>
                                                    <dt>{t("Connection state")}</dt>
                                                    <dd>{row.data?.connection_state || "—"}</dd>
                                                </div>
                                                <div>
                                                    <dt>{t("ESXi version")}</dt>
                                                    <dd>{row.data?.host_version || "—"}</dd>
                                                </div>
                                                <div>
                                                    <dt>{t("BIOS UUID")}</dt>
                                                    <dd className="vmw-mono">{row.bios_uuid || "—"}</dd>
                                                </div>
                                                <div>
                                                    <dt>{t("Instance UUID")}</dt>
                                                    <dd className="vmw-mono">{row.instance_uuid || "—"}</dd>
                                                </div>
                                            </dl>
                                        </td>
                                    </tr>
                                )}
                                </Fragment>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}

export const VmwarePage = () => {
    const dispatch = useDispatch();
    const { assetTypes } = useSelector((state) => state.assets);
    const { connections, error, successMessage } = useSelector((state) => state.vmware);
    const [editing, setEditing] = useState(null);
    const [adding, setAdding] = useState(false);

    useEffect(() => {
        dispatch(fetchConnections());
        dispatch(fetchPending("pending"));
        dispatch(fetchAssetTypes());
    }, [dispatch]);

    useEffect(() => {
        if (!error && !successMessage) return;
        const timer = setTimeout(() => dispatch(clearMessages()), 6000);
        return () => clearTimeout(timer);
    }, [error, successMessage, dispatch]);

    const needsTrust = connections.filter(
        (c) => c.last_sync_status === "failed" && (c.last_error || "").includes("certificate")
    );

    return (
        <div>
            <DiscoveryTabs />
            <div className="vmw-page">
            <header className="vmw-head">
                <div>
                    <h1>{t("VMware inventory sync")}</h1>
                    <p className="vmw-muted">
                        {t("Reads the virtual machines from your vCenters and standalone ESXi hosts, and keeps the asset inventory in step with them. Nothing is changed on VMware.")}
                    </p>
                </div>
                <button type="button" className="bkm-btn bkm-btn-primary" onClick={() => setAdding(true)}>
                    {t("Add connection")}
                </button>
            </header>

            {(error || successMessage) && (
                <div className={`vmw-toast ${error ? "vmw-toast-error" : "vmw-toast-success"}`}>
                    {error || successMessage}
                </div>
            )}

            {needsTrust.map((connection) => (
                <div key={connection.id} className="vmw-toast vmw-toast-error">
                    {t("The certificate of {{name}} changed.", { name: connection.name })}
                    <button type="button" className="bkm-btn"
                            onClick={() => dispatch(trustCertificate(connection.id))}>
                        {t("Accept the new certificate")}
                    </button>
                </div>
            ))}

            <section className="vmw-section">
                <h2>{t("Connections")}</h2>
                <ConnectionsTable onEdit={setEditing} />
            </section>

            <section className="vmw-section">
                <h2>{t("Approval queue")}</h2>
                <PendingQueue assetTypes={assetTypes || []} />
            </section>

            </div>

            {(adding || editing) && (
                <ConnectionModal
                    connection={editing}
                    assetTypes={assetTypes || []}
                    onClose={() => { setAdding(false); setEditing(null); }}
                />
            )}
        </div>
    );
};

export default VmwarePage;
