/**
 * The services an asset provides.
 *
 * The list comes from the server (GET /api/targets/services,
 * app/core/asset_services.py) - the same targets the audit and hardening
 * pickers run against - so a service added there appears here without a
 * frontend change, and a recorded service always names something the engine
 * can actually audit.
 *
 * `ServicePicker` is the form control (record what a machine does);
 * `ServiceBadges` shows what was recorded, with a link into the audit and
 * hardening forms already set to that asset and that service.
 */
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import api from "../../config/api.js";
import { t as tr } from "../../i18n";
import "../../assets/ProvidedServices.css";

// The catalog is static for a session: fetch it once, share it.
let cache = null;
let inFlight = null;

export function loadServiceCatalog() {
    if (cache) return Promise.resolve(cache);
    if (!inFlight) {
        inFlight = api.get("/api/targets/services")
            .then((res) => {
                cache = res.data;
                return cache;
            })
            .finally(() => { inFlight = null; });
    }
    return inFlight;
}

export function useServiceCatalog() {
    const [catalog, setCatalog] = useState(cache);
    const [failed, setFailed] = useState(false);

    useEffect(() => {
        if (catalog) return;
        let cancelled = false;
        loadServiceCatalog()
            .then((data) => { if (!cancelled) setCatalog(data); })
            .catch(() => { if (!cancelled) setFailed(true); });
        return () => { cancelled = true; };
    }, [catalog]);

    return { catalog, failed };
}

// The audit/hardening form for a service on an asset, pre-filled. The forms read
// these from the URL (AuditingForm / HardeningConnectionForm).
export const auditLink = (assetId, serviceId) =>
    `/audit?asset=${assetId}&device_type=${encodeURIComponent(serviceId)}`;

export const hardeningLink = (assetId, serviceId) =>
    `/hardening?mode=fix-all&asset=${assetId}&device_type=${encodeURIComponent(serviceId)}`;

export function ServicePicker({ value = [], onChange, disabled = false }) {
    const { catalog, failed } = useServiceCatalog();
    const selected = new Set(value);

    if (failed) {
        return <span className="svc-hint">{tr("Could not load the list of services.")}</span>;
    }
    if (!catalog) {
        return <span className="svc-hint">{tr("Loading services…")}</span>;
    }

    const toggle = (id) => {
        if (disabled) return;
        const next = selected.has(id) ? value.filter((v) => v !== id) : [...value, id];
        onChange(next);
    };

    return (
        <div className="svc-picker">
            {(catalog.groups || []).map((group) => {
                const services = (catalog.services || []).filter((s) => s.group === group.id);
                if (!services.length) return null;
                return (
                    <div key={group.id} className="svc-group">
                        <div className="svc-group-label">{tr(group.label)}</div>
                        <div className="svc-chips">
                            {services.map((service) => {
                                const on = selected.has(service.id);
                                return (
                                    <button
                                        type="button"
                                        key={service.id}
                                        className={`svc-chip ${on ? "on" : ""}`}
                                        onClick={() => toggle(service.id)}
                                        disabled={disabled}
                                        aria-pressed={on}
                                        title={tr(service.description)}
                                    >
                                        <span className="svc-monogram">{service.monogram}</span>
                                        {tr(service.label)}
                                    </button>
                                );
                            })}
                        </div>
                    </div>
                );
            })}
        </div>
    );
}

export function ServiceBadges({ assetId, services = [], showActions = true }) {
    const { catalog } = useServiceCatalog();
    if (!services.length) return <span className="svc-none">-</span>;

    const byId = new Map(((catalog && catalog.services) || []).map((s) => [s.id, s]));

    return (
        <span className="svc-badges">
            {services.map((id) => {
                const service = byId.get(id);
                const label = service ? tr(service.label) : id;
                return (
                    <span key={id} className="svc-badge" title={label}>
                        <Link className="svc-badge-label" to={auditLink(assetId, id)}>{label}</Link>
                        {showActions && (
                            <Link
                                className="svc-badge-action"
                                to={hardeningLink(assetId, id)}
                                title={tr("Harden {{service}}", { service: label })}
                            >
                                <i className="fa-solid fa-wrench"></i>
                            </Link>
                        )}
                    </span>
                );
            })}
        </span>
    );
}
