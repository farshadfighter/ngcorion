/**
 * Organisation-defined benchmarks (/remediation/custom-benchmarks).
 *
 * A national or sector requirement adds checks on top of the standard benchmark. A
 * benchmark belongs to one device family; each check is one regular expression over
 * one collected section, and its compliant state is the pattern being present or
 * absent. The backend (app/modules/custom_benchmarks) turns them into ordinary rules,
 * so they are scored and reported next to the standard checks.
 *
 * Endpoints: /api/custom-benchmarks (app/modules/custom_benchmarks/router.py).
 */
import { useCallback, useEffect, useState } from "react";
import api from "../../config/api.js";
import { t } from "../../i18n";
import { apiErrorDetail } from "../../utils/apiError.js";

const EMPTY_BENCHMARK = { name: "", version: "", description: "", device_type: "linux", is_active: true };
const EMPTY_CHECK = {
    check_id: "", title: "", section: "", severity: "medium", level: "L1",
    section_name: "", pattern: "", expectation: "present", remediation: "", manual: false,
};

const input = { width: "100%", padding: "6px 8px", border: "1px solid #cbd5e1", borderRadius: 6, fontSize: 13 };
const label = { display: "block", fontSize: 12, color: "#475569", marginBottom: 3 };
const row = { display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 8 };
const button = { padding: "7px 14px", borderRadius: 6, border: "none", background: "#2563eb", color: "#fff", cursor: "pointer", fontSize: 13 };
const danger = { ...button, background: "#dc2626", padding: "4px 10px" };
const card = { border: "1px solid #e2e8f0", borderRadius: 8, padding: 14, marginBottom: 12, background: "#fff" };

export const CustomBenchmarksPage = () => {
    const [benchmarks, setBenchmarks] = useState([]);
    const [meta, setMeta] = useState({ device_types: [], expectations: [], severities: [], levels: [] });
    const [form, setForm] = useState(EMPTY_BENCHMARK);
    const [checkForms, setCheckForms] = useState({});
    const [error, setError] = useState("");
    const [busy, setBusy] = useState(false);

    const fetchAll = useCallback(() => Promise.all([
        api.get("/api/custom-benchmarks"),
        api.get("/api/custom-benchmarks/meta"),
    ]), []);

    const apply = useCallback(([list, m]) => {
        setBenchmarks(list.data);
        setMeta(m.data);
        setError("");
    }, []);

    const load = useCallback(async () => {
        try {
            apply(await fetchAll());
        } catch (err) {
            setError(apiErrorDetail(err, t("Failed to load custom benchmarks")));
        }
    }, [apply, fetchAll]);

    // The first load writes its answers from the promise's own callback: a state write in the effect
    // body would render the page a second time for a list that has not arrived yet.
    useEffect(() => {
        let cancelled = false;
        fetchAll()
            .then((data) => { if (!cancelled) apply(data); })
            .catch((err) => {
                if (!cancelled) setError(apiErrorDetail(err, t("Failed to load custom benchmarks")));
            });
        return () => { cancelled = true; };
    }, [apply, fetchAll]);

    const change = (setter) => (e) => {
        const { name, value, type, checked } = e.target;
        setter((prev) => ({ ...prev, [name]: type === "checkbox" ? checked : value }));
    };

    const createBenchmark = async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
            await api.post("/api/custom-benchmarks", form);
            setForm(EMPTY_BENCHMARK);
            await load();
        } catch (err) {
            setError(apiErrorDetail(err, t("Failed to create the benchmark")));
        } finally {
            setBusy(false);
        }
    };

    const removeBenchmark = async (id) => {
        if (!window.confirm(t("Delete this benchmark and its checks?"))) return;
        try {
            await api.delete(`/api/custom-benchmarks/${id}`);
            await load();
        } catch (err) {
            setError(apiErrorDetail(err, t("Failed to delete the benchmark")));
        }
    };

    const toggleActive = async (benchmark) => {
        try {
            await api.put(`/api/custom-benchmarks/${benchmark.id}`, {
                name: benchmark.name, version: benchmark.version, description: benchmark.description,
                device_type: benchmark.device_type, is_active: !benchmark.is_active,
            });
            await load();
        } catch (err) {
            setError(apiErrorDetail(err, t("Failed to update the benchmark")));
        }
    };

    const checkForm = (id) => checkForms[id] || EMPTY_CHECK;
    const setCheckField = (id) => (e) => {
        const { name, value, type, checked } = e.target;
        setCheckForms((prev) => ({
            ...prev,
            [id]: { ...(prev[id] || EMPTY_CHECK), [name]: type === "checkbox" ? checked : value },
        }));
    };

    const addCheck = async (e, id) => {
        e.preventDefault();
        const body = checkForm(id);
        setBusy(true);
        try {
            await api.post(`/api/custom-benchmarks/${id}/checks`, body);
            setCheckForms((prev) => ({ ...prev, [id]: EMPTY_CHECK }));
            await load();
        } catch (err) {
            setError(apiErrorDetail(err, t("Failed to add the check")));
        } finally {
            setBusy(false);
        }
    };

    const removeCheck = async (id, checkId) => {
        try {
            await api.delete(`/api/custom-benchmarks/${id}/checks/${encodeURIComponent(checkId)}`);
            await load();
        } catch (err) {
            setError(apiErrorDetail(err, t("Failed to delete the check")));
        }
    };

    return (
        <div style={{ padding: 16 }}>
            <h2 style={{ marginTop: 0 }}>{t("Organisation benchmarks")}</h2>
            <p style={{ color: "#64748b", fontSize: 13, maxWidth: 900 }}>
                {t("Checks that a national or sector requirement adds on top of the standard benchmark. " +
                   "Each check is a regular expression over one collected section; it is scored and " +
                   "reported next to the standard checks.")}
            </p>

            {error && <div style={{ ...card, borderColor: "#fecaca", color: "#b91c1c" }}>{error}</div>}

            <form onSubmit={createBenchmark} style={card}>
                <h3 style={{ marginTop: 0, fontSize: 15 }}>{t("New benchmark")}</h3>
                <div style={row}>
                    <div>
                        <label style={label}>{t("Name")}</label>
                        <input style={input} name="name" value={form.name} onChange={change(setForm)} required />
                    </div>
                    <div>
                        <label style={label}>{t("Version")}</label>
                        <input style={input} name="version" value={form.version} onChange={change(setForm)} />
                    </div>
                </div>
                <div style={row}>
                    <div>
                        <label style={label}>{t("Device family")}</label>
                        <select style={input} name="device_type" value={form.device_type} onChange={change(setForm)}>
                            {meta.device_types.map((dt) => <option key={dt} value={dt}>{dt}</option>)}
                        </select>
                    </div>
                    <div>
                        <label style={label}>{t("Description")}</label>
                        <input style={input} name="description" value={form.description} onChange={change(setForm)} />
                    </div>
                </div>
                <button style={button} disabled={busy}>{t("Create")}</button>
            </form>

            {benchmarks.map((b) => (
                <div key={b.id} style={card}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                        <div>
                            <strong>{b.name}</strong> {b.version ? <span style={{ color: "#64748b" }}>v{b.version}</span> : null}
                            <span style={{ marginLeft: 8, fontSize: 12, color: "#64748b" }}>
                                {b.device_type} · {b.checks.length} {t("checks")}
                            </span>
                        </div>
                        <div style={{ display: "flex", gap: 8 }}>
                            <button style={{ ...button, background: b.is_active ? "#059669" : "#94a3b8" }}
                                    onClick={() => toggleActive(b)}>
                                {b.is_active ? t("Active") : t("Inactive")}
                            </button>
                            <button style={danger} onClick={() => removeBenchmark(b.id)}>{t("Delete")}</button>
                        </div>
                    </div>

                    {b.checks.length > 0 && (
                        <table style={{ width: "100%", marginTop: 10, fontSize: 12, borderCollapse: "collapse" }}>
                            <thead>
                                <tr style={{ textAlign: "left", color: "#64748b" }}>
                                    <th>{t("ID")}</th><th>{t("Title")}</th><th>{t("Section")}</th>
                                    <th>{t("Pattern")}</th><th>{t("Compliant when")}</th><th />
                                </tr>
                            </thead>
                            <tbody>
                                {b.checks.map((c) => (
                                    <tr key={c.check_id} style={{ borderTop: "1px solid #f1f5f9" }}>
                                        <td>{c.check_id}</td>
                                        <td>{c.title}</td>
                                        <td>{c.section_name}</td>
                                        <td><code>{c.pattern}</code></td>
                                        <td>{c.expectation === "present" ? t("pattern present") : t("pattern absent")}</td>
                                        <td><button style={danger} onClick={() => removeCheck(b.id, c.check_id)}>×</button></td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}

                    <form onSubmit={(e) => addCheck(e, b.id)} style={{ marginTop: 12, borderTop: "1px dashed #e2e8f0", paddingTop: 10 }}>
                        <div style={row}>
                            <div>
                                <label style={label}>{t("Check id")}</label>
                                <input style={input} name="check_id" value={checkForm(b.id).check_id} onChange={setCheckField(b.id)} required />
                            </div>
                            <div>
                                <label style={label}>{t("Title")}</label>
                                <input style={input} name="title" value={checkForm(b.id).title} onChange={setCheckField(b.id)} required />
                            </div>
                        </div>
                        <div style={row}>
                            <div>
                                <label style={label}>{t("Section (collected)")}</label>
                                <input style={input} name="section_name" value={checkForm(b.id).section_name}
                                       onChange={setCheckField(b.id)} placeholder="e.g. SSHD, K8S_RBAC" required />
                            </div>
                            <div>
                                <label style={label}>{t("Pattern (regular expression)")}</label>
                                <input style={input} name="pattern" value={checkForm(b.id).pattern}
                                       onChange={setCheckField(b.id)} required />
                            </div>
                        </div>
                        <div style={row}>
                            <div>
                                <label style={label}>{t("Compliant when")}</label>
                                <select style={input} name="expectation" value={checkForm(b.id).expectation} onChange={setCheckField(b.id)}>
                                    {meta.expectations.map((x) => <option key={x} value={x}>{x}</option>)}
                                </select>
                            </div>
                            <div>
                                <label style={label}>{t("Severity / level")}</label>
                                <div style={{ display: "flex", gap: 8 }}>
                                    <select style={input} name="severity" value={checkForm(b.id).severity} onChange={setCheckField(b.id)}>
                                        {meta.severities.map((x) => <option key={x} value={x}>{x}</option>)}
                                    </select>
                                    <select style={input} name="level" value={checkForm(b.id).level} onChange={setCheckField(b.id)}>
                                        {meta.levels.map((x) => <option key={x} value={x}>{x}</option>)}
                                    </select>
                                </div>
                            </div>
                        </div>
                        <button style={button} disabled={busy}>{t("Add check")}</button>
                    </form>
                </div>
            ))}
        </div>
    );
};

export default CustomBenchmarksPage;
