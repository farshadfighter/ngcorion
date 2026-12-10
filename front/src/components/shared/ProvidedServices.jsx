/**
 * The services an asset provides.
 *
 * `ServicePicker` is the form control (record what a machine does);
 * `ServiceBadges` shows what was recorded, with a link into the audit and
 * hardening forms already set to that asset and that service. The catalog
 * fetch and the two link builders live in ./providedServices.js, so this file
 * exports components only.
 */
import { Link } from "react-router-dom";
import { t as tr } from "../../i18n";
import { useServiceCatalog, auditLink, hardeningLink } from "./providedServices";
import "../../assets/ProvidedServices.css";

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
