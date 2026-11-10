import React, { useEffect, useState } from "react";
import { useDispatch, useSelector } from "react-redux";

import api from "../../config/api.js";
import { fetchSection, saveSection } from "../../store/systemConfigSlice";
import { ConfigModal } from "./ConfigModal";
import { SecretField } from "./SecretField";
import { t, n } from "../../i18n";
import { tb } from "../../i18n/backendText";

const SECTION = "proxy";

/** What can go through the proxy (app/core/outbound.py); SMS, webhooks and mail never do. */
const USES = [
    { key: "feeds", label: t("Vulnerability and end-of-life feeds"), hint: t("NVD, CISA KEV, EPSS, OSV.dev, endoflife.date") },
    { key: "license", label: t("License server"), hint: "lic.ngcorion.com" },
    { key: "updates", label: t("Software updates"), hint: "git.ngcorion.com" },
];

const VIA = {
    proxy: t("through the proxy"),
    direct: t("directly"),
    environment: t("as the server's environment decides"),
};

const ProxyForm = ({ stored, onClose }) => {
    const dispatch = useDispatch();
    const { saving, errors } = useSelector((state) => state.systemConfig);
    const config = stored?.config;

    const [enabled, setEnabled] = useState(config ? !!config.enabled : true);
    const [url, setUrl] = useState(config?.url || "");
    const [username, setUsername] = useState(config?.username || "");
    const [password, setPassword] = useState(config?.password || "");
    const [noProxy, setNoProxy] = useState((config?.no_proxy || []).join("\n"));
    const [uses, setUses] = useState(config?.uses || { feeds: true, license: true, updates: true });
    const [localError, setLocalError] = useState(null);
    const [testing, setTesting] = useState(false);
    const [test, setTest] = useState(null);

    const payload = () => ({
        enabled,
        url: url.trim(),
        username: username.trim() || null,
        password: username.trim() ? password : null,
        no_proxy: noProxy.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
        uses,
    });

    const validate = () => {
        if (!url.trim()) return t("Enter the proxy address, e.g. http://proxy.example.local:3128.");
        if (!/^https?:\/\/[^\s/]+\/?$/i.test(url.trim())) {
            return t("The proxy address is http:// or https://, a host and a port, e.g. http://proxy.example.local:3128.");
        }
        return null;
    };

    const errorOf = (e) => {
        const detail = e?.response?.data?.detail;
        if (Array.isArray(detail)) return detail.map((d) => tb(String(d.msg || "").replace(/^Value error, /, ""))).join(" ");
        return tb(detail || e?.message || t("The request failed"));
    };

    const handleSave = async () => {
        const problem = validate();
        setLocalError(problem);
        if (problem) return;
        const res = await dispatch(saveSection({ section: SECTION, payload: payload() }));
        if (saveSection.fulfilled.match(res)) onClose();
    };

    const handleTest = async () => {
        const problem = validate();
        setLocalError(problem);
        setTest(null);
        if (problem) return;
        setTesting(true);
        try {
            const { data } = await api.post("/api/system/proxy/test", payload());
            setTest(data);
        } catch (e) {
            setLocalError(errorOf(e));
        } finally {
            setTesting(false);
        }
    };

    return (
        <ConfigModal
            title={t("Outbound proxy")}
            onClose={onClose}
            onSave={handleSave}
            isSaving={!!saving[SECTION]}
            error={localError || (errors[SECTION] && tb(errors[SECTION]))}
        >
            <p className="sc-hint">
                {t("For networks where the internet is reached only through a proxy. A plain (CONNECT) proxy: certificates are checked end to end, so a proxy that opens TLS with its own certificate is not supported. SMS, webhooks and mail always connect directly.")}
            </p>
            {stored?.environment_proxy && (
                <p className="sc-warning">{t("The server's environment (.env) also sets HTTPS_PROXY; the setting here takes its place while it is on.")}</p>
            )}

            <label className="sc-checkbox">
                <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
                <span>{t("Use an outbound proxy")}</span>
            </label>

            <label className="sc-field">
                <span>{t("Proxy address")}</span>
                <input type="text" dir="ltr" value={url} onChange={(e) => setUrl(e.target.value)}
                       placeholder="http://proxy.example.local:3128" maxLength={300} disabled={!enabled} />
            </label>

            <div className="sc-row">
                <label className="sc-field">
                    <span>{t("Username")} <em>{t("(optional)")}</em></span>
                    <input type="text" dir="ltr" value={username} onChange={(e) => setUsername(e.target.value)}
                           maxLength={255} autoComplete="off" disabled={!enabled} />
                </label>
                {username.trim() && enabled && (
                    <SecretField label={t("Password")} value={password} onChange={setPassword} />
                )}
            </div>

            <label className="sc-field">
                <span>{t("Connect directly to")} <em>{t("(optional; one per line)")}</em></span>
                <textarea dir="ltr" rows={3} value={noProxy} onChange={(e) => setNoProxy(e.target.value)}
                          placeholder={"localhost\n.corp.local\n10.0.0.0/8"} disabled={!enabled} />
            </label>

            <fieldset className="sc-fieldset" disabled={!enabled}>
                <legend>{t("Use the proxy for")}</legend>
                {USES.map((u) => (
                    <label key={u.key} className="sc-checkbox">
                        <input type="checkbox" checked={!!uses[u.key]}
                               onChange={(e) => setUses({ ...uses, [u.key]: e.target.checked })} />
                        <span className="sc-use">{u.label}<small dir="ltr">{u.hint}</small></span>
                    </label>
                ))}
            </fieldset>

            <div className="sc-test">
                <p className="sc-test-title">{t("Test the connection")}</p>
                <p className="sc-test-note">{t("Reaches NVD, OSV.dev, the license server and the release server with the settings above, before or after saving them.")}</p>
                <div className="sc-test-row">
                    <button type="button" className="sc-btn sc-btn-ghost" onClick={handleTest} disabled={testing}>
                        {testing ? <><i className="fa-solid fa-spinner fa-spin" /> {t("Testing…")}</> : t("Test")}
                    </button>
                </div>
                {test && (
                    <ul className="sc-proxy-results">
                        {test.results.map((r) => (
                            <li key={r.name} className={r.ok ? "sc-test-ok" : "sc-test-fail"}>
                                <i className={`fa-solid ${r.ok ? "fa-circle-check" : "fa-circle-exclamation"}`} />{" "}
                                <b dir="ltr">{r.name}</b> ({VIA[r.via]}): {r.ok ? t("Reached (HTTP {{code}}).", { code: n(r.status) }) : tb(r.message)}
                            </li>
                        ))}
                    </ul>
                )}
            </div>
        </ConfigModal>
    );
};

/** Outbound proxy (administrators only): GET/PUT /api/system/proxy, POST /api/system/proxy/test. */
export const ProxyConfigModal = ({ onClose }) => {
    const dispatch = useDispatch();
    const { sections, loading, errors } = useSelector((state) => state.systemConfig);
    const stored = sections[SECTION];

    useEffect(() => { dispatch(fetchSection(SECTION)); }, [dispatch]);

    if (!stored) {
        return (
            <ConfigModal title={t("Outbound proxy")} onClose={onClose} onSave={onClose}
                         isLoading={!!loading[SECTION]} error={errors[SECTION]} />
        );
    }
    return <ProxyForm stored={stored} onClose={onClose} />;
};

export default ProxyConfigModal;
