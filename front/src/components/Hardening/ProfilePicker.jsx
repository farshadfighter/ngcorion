/**
 * "Sign in with a stored profile" - the first choice on every audit and hardening form.
 *
 * A delegated operator never holds the device's password: they pick a profile the
 * administrator granted them and the server signs in with the stored secret. Anyone else
 * may still type the credentials, so the profile is offered, not imposed - except for a
 * limited operator, for whom the server refuses typed credentials (so the form says why).
 *
 * Only profiles of the kind this technology signs in with are listed.
 */
import { useEffect, useState } from "react";
import api from "../../config/api";
import { t } from "../../i18n";

const selectStyle = {
    width: "450px",
    padding: "8px 12px",
    border: "1px solid #d1d5db",
    borderRadius: "6px",
    fontSize: "13px",
    color: "#111827",
    background: "white",
};
const hint = { fontSize: "12px", color: "#7f8c8d", display: "block", marginTop: "4px" };

export default function ProfilePicker({ technology, value, onChange, disabled = false }) {
    const [profiles, setProfiles] = useState([]);
    const [limited, setLimited] = useState(false);
    const [error, setError] = useState(null);

    useEffect(() => {
        let live = true;
        (async () => {
            try {
                const [list, kinds, me] = await Promise.all([
                    api.get("/api/credential-profiles"),
                    api.get("/api/credential-profiles/technologies"),
                    api.get("/api/asset-scope/me"),
                ]);
                if (!live) return;
                const kind = (kinds.data || {})[technology];
                setProfiles((list.data || []).filter((p) => !kind || p.kind === kind));
                setLimited(me.data?.mode === "limited");
            } catch {
                if (live) setError(t("Could not load the credential profiles."));
            }
        })();
        return () => { live = false; };
    }, [technology]);

    return (
        <div style={{ marginBottom: "14px" }}>
            <label style={{ display: "block", fontSize: "13px", fontWeight: 600, marginBottom: "6px" }}>
                {t("Sign in with a credential profile")}
            </label>
            <select
                style={selectStyle}
                value={value || ""}
                disabled={disabled}
                onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}
            >
                <option value="">
                    {limited ? t("Choose a profile (required)") : t("Type the credentials instead")}
                </option>
                {profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                        {p.name} · {p.username}
                        {p.rotation_due ? ` · ${t("password rotation due")}` : ""}
                    </option>
                ))}
            </select>
            {limited && (
                <span style={hint}>
                    {t("Your access is limited, so the device password is never shown to you: the server signs in with the profile.")}
                </span>
            )}
            {error && <span style={{ ...hint, color: "#b91c1c" }}>{error}</span>}
        </div>
    );
}
