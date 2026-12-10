/**
 * The services an asset provides - the parts that are not components.
 *
 * The list comes from the server (GET /api/targets/services,
 * app/core/asset_services.py) - the same targets the audit and hardening
 * pickers run against - so a service added there appears here without a
 * frontend change, and a recorded service always names something the engine
 * can actually audit.
 *
 * Kept out of ProvidedServices.jsx so that file exports components only, which
 * is what fast refresh needs to keep the page's state across an edit.
 */
import { useEffect, useState } from "react";
import api from "../../config/api.js";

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
