/**
 * The address register: which networks exist, what is inside them, and what does
 * not add up.
 *
 * It never hands out an address - NGCorion cannot know what a DHCP server has
 * leased - so the wording is "not in the inventory", never "free".
 */
import { useEffect, useState } from "react";
import { useDispatch, useSelector } from "react-redux";
import {
    addReservation,
    clearCurrent,
    clearMessages,
    createNetwork,
    deleteNetwork,
    deleteReservation,
    fetchFindings,
    fetchNetwork,
    fetchNetworks,
    fetchSummary,
} from "../../store/ipamSlice.jsx";
import { t } from "../../i18n";
import Modal from "../shared/Modal.jsx";
import "../../assets/Ipam.css";

const EMPTY = {
    name: "",
    cidr: "",
    vlan: "",
    gateway: "",
    dhcp_start: "",
    dhcp_end: "",
    description: "",
};

const percentClass = (value) => (value >= 90 ? "full" : value >= 70 ? "high" : "ok");

function NetworkForm({ onClose }) {
    const dispatch = useDispatch();
    const { isSaving } = useSelector((state) => state.ipam);
    const [form, setForm] = useState(EMPTY);
    const set = (field) => (event) => setForm((f) => ({ ...f, [field]: event.target.value }));

    const submit = async (event) => {
        event.preventDefault();
        const payload = Object.fromEntries(
            Object.entries(form).map(([k, v]) => [k, v.trim() === "" ? null : v.trim()])
        );
        payload.name = form.name.trim();
        payload.cidr = form.cidr.trim();
        const done = await dispatch(createNetwork(payload));
        if (!done.error) onClose();
    };

    return (
        <Modal
            title={t("Add a network")}
            onClose={onClose}
            onSubmit={submit}
            width="640px"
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
                    <input className="ngc-input" value={form.name} onChange={set("name")} required maxLength={120}
                           placeholder={t("Office network")} />
                </label>
                <label className="ngc-field">{t("Network")}
                    <input className="ngc-input" value={form.cidr} onChange={set("cidr")} required
                           placeholder="10.20.30.0/24" />
                </label>
                <label className="ngc-field">{t("VLAN")}
                    <input className="ngc-input" value={form.vlan} onChange={set("vlan")} maxLength={20} />
                </label>
                <label className="ngc-field">{t("Gateway")}
                    <input className="ngc-input" value={form.gateway} onChange={set("gateway")} maxLength={64} />
                </label>
                <label className="ngc-field">{t("DHCP pool starts at")}
                    <input className="ngc-input" value={form.dhcp_start} onChange={set("dhcp_start")} maxLength={64} />
                </label>
                <label className="ngc-field">{t("and ends at")}
                    <input className="ngc-input" value={form.dhcp_end} onChange={set("dhcp_end")} maxLength={64} />
                </label>
                <label className="ngc-field ngc-field-full">{t("Description")}
                    <input className="ngc-input" value={form.description} onChange={set("description")} />
                </label>
            </div>

            <p className="ngc-hint">
                {t("Fill in the DHCP pool when this network has one: those addresses are counted apart, because which of them are in use is not known here.")}
            </p>
        </Modal>
    );
}

function ReservationForm({ subnetId, onClose }) {
    const dispatch = useDispatch();
    const [address, setAddress] = useState("");
    const [label, setLabel] = useState("");

    const submit = async (event) => {
        event.preventDefault();
        const done = await dispatch(addReservation({
            subnetId,
            payload: { ip_address: address.trim(), label: label.trim() },
        }));
        if (!done.error) onClose();
    };

    return (
        <form className="ipm-reserve" onSubmit={submit}>
            <input value={address} onChange={(e) => setAddress(e.target.value)} required
                   placeholder={t("Address")} />
            <input value={label} onChange={(e) => setLabel(e.target.value)} required
                   placeholder={t("What holds it (gateway, printer…)")} />
            <button type="submit" className="bkm-btn bkm-btn-primary">{t("Reserve")}</button>
            <button type="button" className="bkm-btn" onClick={onClose}>{t("Cancel")}</button>
        </form>
    );
}

function NetworkDetail({ id }) {
    const dispatch = useDispatch();
    const { current, error } = useSelector((state) => state.ipam);
    const [reserving, setReserving] = useState(false);

    useEffect(() => {
        dispatch(fetchNetwork(id));
        return () => dispatch(clearCurrent());
    }, [dispatch, id]);

    if (!current || current.subnet?.id !== id) {
        return <div className="ipm-empty">{error || t("Loading…")}</div>;
    }
    const { subnet, reservations, members, members_total } = current;

    return (
        <div className="ipm-detail">
            <div className="ipm-detail-head">
                <div>
                    <h2>{subnet.name}</h2>
                    <div className="ipm-muted">
                        {subnet.cidr}
                        {subnet.vlan ? ` · VLAN ${subnet.vlan}` : ""}
                        {subnet.gateway ? ` · ${t("Gateway")} ${subnet.gateway}` : ""}
                    </div>
                </div>
                <button type="button" className="bkm-btn" onClick={() => setReserving(true)}>
                    {t("Reserve an address")}
                </button>
            </div>

            {reserving && (
                <ReservationForm subnetId={id} onClose={() => setReserving(false)} />
            )}

            <div className="ipm-counts">
                <div><b>{subnet.total}</b> {t("addresses")}</div>
                <div><b>{subnet.in_inventory}</b> {t("in the inventory")}</div>
                <div><b>{subnet.reserved}</b> {t("reserved")}</div>
                <div><b>{subnet.dhcp_pool}</b> {t("in the DHCP pool")}</div>
                <div><b>{subnet.not_in_inventory}</b> {t("not in the inventory")}</div>
            </div>

            <p className="ipm-hint">
                {t("An address inside the DHCP pool is counted apart: NGCorion cannot see the leases, so it does not claim those addresses are free.")}
            </p>

            {reservations.length > 0 && (
                <section>
                    <h3>{t("Reserved addresses")}</h3>
                    <table className="ipm-table">
                        <thead>
                            <tr><th>{t("Address")}</th><th>{t("What holds it")}</th><th /></tr>
                        </thead>
                        <tbody>
                            {reservations.map((row) => (
                                <tr key={row.id}>
                                    <td>{row.ip_address}</td>
                                    <td>{row.label}</td>
                                    <td>
                                        <button type="button" className="bkm-btn"
                                                onClick={() => dispatch(deleteReservation({ id: row.id, subnetId: id }))}>
                                            {t("Delete")}
                                        </button>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </section>
            )}

            <section>
                <h3>
                    {t("Assets in this network")} ({members_total})
                    {members_total > members.length && (
                        <span className="ipm-muted"> — {t("showing the first {{count}}", { count: members.length })}</span>
                    )}
                </h3>
                {members.length === 0 ? (
                    <div className="ipm-empty">{t("No asset holds an address in this network.")}</div>
                ) : (
                    <table className="ipm-table">
                        <thead>
                            <tr>
                                <th>{t("Address")}</th><th>{t("Asset")}</th><th>{t("State")}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {members.map((member) => (
                                <tr key={member.asset_id}>
                                    <td>{member.ip_address}</td>
                                    <td>{member.asset_name}</td>
                                    <td>
                                        {member.in_dhcp_pool
                                            ? <span className="ipm-tag pool">{t("Inside the DHCP pool")}</span>
                                            : <span className="ipm-tag ok">{t("In the inventory")}</span>}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                )}
            </section>
        </div>
    );
}

export const IpamPage = () => {
    const dispatch = useDispatch();
    const { summary, networks, findings, isLoading, error, successMessage } =
        useSelector((state) => state.ipam);
    const [adding, setAdding] = useState(false);
    const [selected, setSelected] = useState(null);

    useEffect(() => {
        dispatch(fetchNetworks());
        dispatch(fetchSummary());
        dispatch(fetchFindings());
    }, [dispatch]);

    useEffect(() => {
        if (!error && !successMessage) return;
        const timer = setTimeout(() => dispatch(clearMessages()), 6000);
        return () => clearTimeout(timer);
    }, [error, successMessage, dispatch]);

    return (
        <div className="ipm-page">
            <header className="ipm-head">
                <div>
                    <h1>{t("IP address register")}</h1>
                    <p className="ipm-muted">
                        {t("Which networks you have and what sits in them. NGCorion reads the addresses other parts of the product already collect; it never hands one out.")}
                    </p>
                </div>
                <button type="button" className="bkm-btn bkm-btn-primary" onClick={() => setAdding(true)}>
                    {t("Add a network")}
                </button>
            </header>

            {(error || successMessage) && (
                <div className={`ipm-toast ${error ? "ipm-toast-error" : "ipm-toast-success"}`}>
                    {error || successMessage}
                </div>
            )}

            {summary && (
                <div className="ipm-summary">
                    <div className="ipm-stat">
                        <span className="ipm-stat-value">{summary.subnets}</span>
                        <span className="ipm-stat-label">{t("networks")}</span>
                    </div>
                    <div className="ipm-stat">
                        <span className="ipm-stat-value">{summary.addresses_in_inventory}</span>
                        <span className="ipm-stat-label">{t("addresses in the inventory")}</span>
                    </div>
                    <div className={`ipm-stat ${summary.addresses_outside_every_network ? "warn" : ""}`}>
                        <span className="ipm-stat-value">{summary.addresses_outside_every_network}</span>
                        <span className="ipm-stat-label">{t("outside every network")}</span>
                    </div>
                    <div className={`ipm-stat ${summary.duplicate_addresses ? "warn" : ""}`}>
                        <span className="ipm-stat-value">{summary.duplicate_addresses}</span>
                        <span className="ipm-stat-label">{t("held by more than one asset")}</span>
                    </div>
                    <div className={`ipm-stat ${summary.unreadable_addresses ? "warn" : ""}`}>
                        <span className="ipm-stat-value">{summary.unreadable_addresses}</span>
                        <span className="ipm-stat-label">{t("addresses that are not addresses")}</span>
                    </div>
                </div>
            )}

            {findings.length > 0 && (
                <section className="ipm-section">
                    <h2>{t("What does not add up")}</h2>
                    <ul className="ipm-findings">
                        {findings.map((finding, index) => (
                            <li key={`${finding.kind}-${index}`} className={`ipm-finding ${finding.kind}`}>
                                <div>{finding.detail}</div>
                                {finding.addresses.length > 0 && finding.kind !== "duplicate_address" && (
                                    <div className="ipm-muted ipm-addresses">
                                        {finding.addresses.slice(0, 40).join(", ")}
                                        {finding.addresses.length > 40 && ` … +${finding.addresses.length - 40}`}
                                    </div>
                                )}
                            </li>
                        ))}
                    </ul>
                </section>
            )}

            <div className="ipm-layout">
                <section className="ipm-section ipm-list">
                    <h2>{t("Networks")}</h2>
                    {isLoading && networks.length === 0 ? (
                        <div className="ipm-empty">{t("Loading…")}</div>
                    ) : networks.length === 0 ? (
                        <div className="ipm-empty">
                            {t("No network yet. Add the ranges you have - as many as you have, one row each.")}
                        </div>
                    ) : (
                        <table className="ipm-table">
                            <thead>
                                <tr>
                                    <th>{t("Network")}</th>
                                    <th>{t("VLAN")}</th>
                                    <th>{t("Used")}</th>
                                    <th>{t("Not in the inventory")}</th>
                                    <th />
                                </tr>
                            </thead>
                            <tbody>
                                {networks.map((network) => (
                                    <tr key={network.id} className={selected === network.id ? "is-on" : ""}
                                        onClick={() => setSelected(network.id)}>
                                        <td>
                                            <div>{network.name}</div>
                                            <div className="ipm-muted">{network.cidr}</div>
                                        </td>
                                        <td>{network.vlan || "—"}</td>
                                        <td>
                                            <div className="ipm-bar" title={`${network.used_percent}%`}>
                                                <span className={percentClass(network.used_percent)}
                                                      style={{ width: `${Math.min(network.used_percent, 100)}%` }} />
                                            </div>
                                            <div className="ipm-muted">{network.used_percent}%</div>
                                        </td>
                                        <td>{network.not_in_inventory}</td>
                                        <td>
                                            <button type="button" className="bkm-btn"
                                                    onClick={(e) => {
                                                        e.stopPropagation();
                                                        if (window.confirm(t("Delete this network? Its reservations go with it. The assets are untouched."))) {
                                                            dispatch(deleteNetwork(network.id));
                                                            if (selected === network.id) setSelected(null);
                                                        }
                                                    }}>
                                                {t("Delete")}
                                            </button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}
                </section>

                <section className="ipm-section ipm-panel">
                    {selected ? (
                        <NetworkDetail id={selected} />
                    ) : (
                        <div className="ipm-empty">
                            {t("Pick a network to see its addresses and what is inside it.")}
                        </div>
                    )}
                </section>
            </div>

            {adding && <NetworkForm onClose={() => setAdding(false)} />}
        </div>
    );
};

export default IpamPage;
