import { NavLink } from "react-router-dom";
import { t } from "../../i18n";
import "../../assets/BackupModule.css";
import "../../assets/Lifecycle.css";

/** NGCorion's own upkeep, one menu entry: the backup of this system and its software updates. */
export function MaintenanceTabs() {
    const chip = ({ isActive }) => `bkm-chip ${isActive ? "is-on" : ""}`;
    return (
        <nav className="bkm-chips sw-tabs" aria-label={t("Backup and software update")}>
            <NavLink to="/settings/system-backup" className={chip}>{t("NGCorion backup")}</NavLink>
            <NavLink to="/settings/software-update" className={chip}>{t("Software update")}</NavLink>
        </nav>
    );
}
