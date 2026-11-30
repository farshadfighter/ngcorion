/**
 * The two ways assets arrive on their own: a network scan, and the virtual
 * machines read from vCenter. One menu entry (Auto Discovery) covers both, so
 * this bar is how you move between them.
 */
import { NavLink } from "react-router-dom";
import { usePermission } from "../../hooks/usePermission.js";
import { t } from "../../i18n";
import "../../assets/DiscoveryTabs.css";

export const DiscoveryTabs = () => {
    const canScan = usePermission("asset_auto_discovery", "read");
    const canVmware = usePermission("vmware", "read");
    const canAgent = usePermission("agent", "read");
    if (!canScan && !canVmware && !canAgent) return null;

    return (
        <nav className="dcv-tabs" aria-label={t("Automatic discovery")}>
            {canScan && (
                <NavLink to="/assets/discovery" end className={({ isActive }) => `dcv-tab ${isActive ? "active" : ""}`}>
                    {t("Network scan")}
                </NavLink>
            )}
            {canVmware && (
                <NavLink to="/vmware" className={({ isActive }) => `dcv-tab ${isActive ? "active" : ""}`}>
                    {t("VMware inventory")}
                </NavLink>
            )}
            {canAgent && (
                <NavLink to="/agent" className={({ isActive }) => `dcv-tab ${isActive ? "active" : ""}`}>
                    {t("Agent")}
                </NavLink>
            )}
        </nav>
    );
};

export default DiscoveryTabs;
