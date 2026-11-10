import { useCallback, useEffect, useRef, useState } from "react";
import api from "../../config/api.js";
import { t, n } from "../../i18n";
import { tb } from "../../i18n/backendText";
import { formatDate, formatDateTime } from "../../utils/dates.js";
import { bytes, errorText } from "../SystemBackup/format.js";
import { MaintenanceTabs } from "./MaintenanceTabs.jsx";
import "../../assets/BackupModule.css";
import "../../assets/Alerts.css";
import "../../assets/Reports.css";
import "../../assets/SystemBackup.css";
import "../../assets/SoftwareUpdate.css";

const STEPS = [
    ["verify", t("Checking the package's signature")],
    ["backup", t("Backing up the database and settings")],
    ["load", t("Loading the new version")],
    ["apply", t("Putting the new files in place")],
    ["start", t("Starting NGCorion")],
    ["check", t("Checking that the new version runs")],
];

const RESULT = {
    done: [t("Installed"), "bkm-pill-ok"],
    rolled_back: [t("Failed, previous version restored"), "bkm-pill-bad"],
    rollback_failed: [t("Failed, restore from a backup"), "bkm-pill-bad"],
    failed: [t("Not installed"), "bkm-pill-bad"],
};

/** Software updates of NGCorion: online (from the release server) or by uploading a package. */
export function SoftwareUpdate() {
    const [s, setS] = useState(null);
    const [error, setError] = useState(null);
    const [restarting, setRestarting] = useState(false);
    const [busy, setBusy] = useState(null);           // "check" | "settings" | ...
    const [confirm, setConfirm] = useState(null);     // {type: "install", pkg} | {type: "rollback"}
    const [upload, setUpload] = useState(null);

    const load = useCallback(() => api.get("/api/software-update/status").then(({ data }) => {
        setS(data);
        setRestarting(false);
        setError(null);
    }).catch((e) => {
        // While an update restarts NGCorion the API does not answer: keep waiting.
        if (!e.response || e.response.status >= 502) setRestarting(true);
        else setError(errorText(e, t("Could not load the update status")));
    }), []);

    useEffect(() => { load(); }, [load]);

    const inst = s?.installer || {};
    const active = restarting || Boolean(s?.pending) || inst.state === "running" || s?.download?.state === "running"
        || (s?.packages || []).some((p) => p.state === "verifying");
    useEffect(() => {
        const timer = setInterval(load, active ? 3000 : 30000);
        return () => clearInterval(timer);
    }, [active, load]);

    const act = (key, request, done) => {
        setBusy(key);
        setError(null);
        return request.then((r) => { done?.(r); return load(); })
            .catch((e) => setError(errorText(e, t("The request failed"))))
            .finally(() => setBusy(null));
    };

    const send = (file) => {
        if (!file) return;
        setUpload({ name: file.name, pct: 0 });
        api.post("/api/software-update/upload", file, {
            headers: { "Content-Type": "application/octet-stream", "X-Filename": encodeURIComponent(file.name) },
            onUploadProgress: (e) => e.total && setUpload({ name: file.name, pct: Math.round((e.loaded / e.total) * 100) }),
        }).then(() => { setUpload(null); load(); })
            .catch((e) => setUpload({ name: file.name, error: errorText(e, t("Could not upload the file")) }));
    };

    if (!s && !restarting) {
        return <div className="bkm-page"><div className="bkm-note">{error || t("Loading…")}</div></div>;
    }

    return (
        <div className="bkm-page sup-page">
            <div className="bkm-head rep-head">
                <div>
                    <div className="bkm-crumb">{t("System")} › {t("Software update")}</div>
                    <h1>{t("Software update")}</h1>
                    <p>{t("New versions of NGCorion: online from the release server, or as a package file for networks without internet access. Every package is checked against NGCorion's signature before it is installed.")}</p>
                </div>
            </div>
            <MaintenanceTabs />

            {error && <div className="bkm-note bkm-note-error" role="alert">{error}</div>}

            {restarting ? (
                <div className="sbk-banner is-warning" role="status">
                    <span className="sbk-mark" aria-hidden="true">↻</span>
                    <div>
                        <b>{t("NGCorion is restarting")}</b>
                        <small>{t("The update is being installed. This page continues by itself when NGCorion answers again; do not turn the appliance off.")}</small>
                    </div>
                </div>
            ) : (
                <>
                    <Banner s={s} />
                    <Notes s={s} />
                    {s.pending && inst.state !== "running" && (
                        <div className="sbk-banner is-warning" role="status">
                            <span className="sbk-mark" aria-hidden="true">…</span>
                            <div>
                                <b>{t("Waiting for the installer")}</b>
                                <small>{t("The request was handed to the appliance's installer; it starts within a few seconds.")}</small>
                            </div>
                        </div>
                    )}
                    {inst.state === "running" && <Progress inst={inst} />}
                    {inst.state === "scheduled" && (
                        <div className="sbk-banner is-warning" role="status">
                            <span className="sbk-mark" aria-hidden="true">⏱</span>
                            <div>
                                <b>{t("Version {{v}} will be installed at {{when}}", { v: n(inst.version_to || ""), when: formatDateTime(inst.at) })}</b>
                                <small>{t("Requested by {{who}}. NGCorion restarts during the update.", { who: inst.by || "—" })}</small>
                            </div>
                            <button type="button" className="bkm-btn" disabled={busy === "cancel"}
                                    onClick={() => act("cancel", api.post("/api/software-update/cancel"))}>{t("Cancel the schedule")}</button>
                        </div>
                    )}

                    <div className="sup-grid">
                        <Online s={s} busy={busy} act={act} />
                        <Offline s={s} upload={upload} onFile={send} />
                    </div>

                    <Packages s={s} busy={busy} act={act}
                              onInstall={(pkg) => setConfirm({ type: "install", pkg })} />
                    <History s={s} onRollback={() => setConfirm({ type: "rollback" })} />
                </>
            )}

            {confirm?.type === "install" && (
                <InstallModal s={s} pkg={confirm.pkg} onClose={() => setConfirm(null)}
                              onDone={() => { setConfirm(null); load(); }} />
            )}
            {confirm?.type === "rollback" && (
                <RollbackModal s={s} onClose={() => setConfirm(null)} onDone={() => { setConfirm(null); load(); }} />
            )}
        </div>
    );
}

/** a > b, for version numbers such as 2.4.1. */
function newer(a, b) {
    const pa = String(a || "").split(".").map(Number), pb = String(b || "").split(".").map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
        if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) > (pb[i] || 0);
    }
    return false;
}

function Banner({ s }) {
    const inst = s.installer || {};
    const newest = (s.available?.versions || [])[0];
    const ready = (s.packages || []).filter((p) => p.state === "verified" && newer(p.version, s.version))
        .sort((a, b) => (newer(a.version, b.version) ? -1 : 1))[0];
    const last = (s.history || [])[0];
    let cls = "is-ok", mark = "✓", title, sub;
    if (last && last.action === "install" && ["rolled_back", "rollback_failed", "failed"].includes(last.result)
        && inst.state !== "running") {
        cls = "is-failed"; mark = "✕";
        title = t("The last update was not installed");
        sub = tb(last.message || "");
    } else if (ready) {
        cls = "is-warning"; mark = "↑";
        title = t("Version {{v}} is ready to install", { v: n(ready.version) });
        sub = t("The package is on this server and its signature is verified; install it from the list of packages.");
    } else if (newest) {
        cls = "is-warning"; mark = "↑";
        title = t("Version {{v}} is available", { v: n(newest.version) });
        sub = t("Installed: {{v}}", { v: n(s.version) });
    } else {
        title = t("NGCorion {{v}}", { v: n(s.version) });
        sub = !s.available?.checked_at ? t("Not checked for new versions yet")
            : s.available.error ? t("The last check for new versions did not succeed ({{when}})", { when: formatDateTime(s.available.checked_at) })
                : t("No newer version found (checked {{when}})", { when: formatDateTime(s.available.checked_at) });
    }
    return (
        <div className={`sbk-banner ${cls}`} role="status">
            <span className="sbk-mark" aria-hidden="true">{mark}</span>
            <div><b>{title}</b>{sub && <small>{sub}</small>}</div>
            <div className="sbk-next"><div>{t("Installed version")}</div><b className="sup-ltr">{n(s.version)}</b></div>
        </div>
    );
}

/** The release notes (a CHANGELOG section): "### Heading" lines and "- item" lists. */
function ReleaseNotes({ text }) {
    // blocks: {head} | {para} | {items}; an indented line continues the item or paragraph above it.
    const blocks = [];
    let last = null;
    for (const raw of String(text || "").replace(/`/g, "").split("\n")) {
        const line = raw.trim();
        if (!line) { last = null; continue; }
        if (line.startsWith("#")) { blocks.push({ head: line.replace(/^#+\s*/, "") }); last = null; }
        else if (/^[-*]\s/.test(line)) {
            let list = blocks[blocks.length - 1];
            if (!list?.items) { list = { items: [] }; blocks.push(list); }
            list.items.push(line.replace(/^[-*]\s*/, ""));
            last = list;
        } else if (last && /^\s/.test(raw)) {
            if (last.items) last.items[last.items.length - 1] += ` ${line}`;
            else last.para += ` ${line}`;
        } else if (last?.para !== undefined) last.para += ` ${line}`;
        else { last = { para: line }; blocks.push(last); }
    }
    return (
        <div className="sup-notes" dir="ltr" lang="en">
            {blocks.map((b, i) => (b.head ? <b key={i}>{b.head}</b>
                : b.items ? <ul key={i}>{b.items.map((x, j) => <li key={j}>{x}</li>)}</ul>
                    : <p key={i}>{b.para}</p>))}
        </div>
    );
}

function Notes({ s }) {
    const inst = s.installer || {};
    const notes = [];
    if (!s.appliance) {
        notes.push(t("This installation runs on Docker, not on the NGCorion appliance: update it with docker compose (admin guide, section 11). New versions are still shown here."));
    } else if (!inst.alive) {
        notes.push(t("The appliance's update installer is not running. Restart the appliance from its console; until then nothing can be installed."));
    }
    if (!s.license_valid) notes.push(t("Updates need a valid license. Renew or activate the license first."));
    return notes.map((text) => <div key={text} className="bkm-note bkm-note-orange" role="note">{text}</div>);
}

function Progress({ inst }) {
    const steps = inst.steps || {};
    return (
        <section className="bkm-card sup-progress" aria-live="polite">
            <h2>{t("Installing version {{v}}", { v: n(inst.version_to || "") })}</h2>
            <p className="bkm-sub">{t("From {{from}}. Started {{when}} by {{who}}. NGCorion restarts during the update; if the new version does not come up, the previous one is restored automatically.",
                { from: n(inst.version_from || ""), when: formatDateTime(inst.started), who: inst.by || "—" })}</p>
            <ol className="sup-steps">
                {STEPS.map(([key, label]) => {
                    const st = steps[key] || (inst.step === "rollback" ? "skipped" : "waiting");
                    return (
                        <li key={key} className={`is-${st}`}>
                            <span aria-hidden="true">{st === "done" ? "✓" : st === "running" ? "…" : "·"}</span>{label}
                        </li>
                    );
                })}
                {inst.step === "rollback" && <li className="is-running"><span aria-hidden="true">↺</span>{t("Going back to the previous version")}</li>}
            </ol>
            {inst.message && <p className="bkm-sub">{tb(inst.message)}</p>}
        </section>
    );
}

function Online({ s, busy, act }) {
    const av = s.available || {};
    const dl = s.download || {};
    const have = new Set((s.packages || []).map((p) => p.version));
    return (
        <section className="bkm-card">
            <h2>{t("Online")}</h2>
            <p className="bkm-sub">{t("For appliances with internet access: new versions come from the NGCorion release server.")}</p>
            <div className="bkm-row-gap">
                <button type="button" className="bkm-btn bkm-btn-primary" disabled={busy === "check"}
                        onClick={() => act("check", api.post("/api/software-update/check"))}>
                    {busy === "check" ? t("Checking…") : t("Check for new versions")}
                </button>
                <label className="sup-check">
                    <input type="checkbox" checked={!!s.settings?.auto_check} disabled={busy === "settings"}
                           onChange={(e) => act("settings", api.put("/api/software-update/settings", { auto_check: e.target.checked }))} />
                    {t("Check every day and notify (alert “New NGCorion version available”)")}
                </label>
            </div>
            {av.checked_at && <p className="bkm-sub">{t("Last checked: {{when}}", { when: formatDateTime(av.checked_at) })}</p>}
            {av.error && <div className="bkm-note bkm-note-error">{tb(av.error)}</div>}
            {(av.versions || []).length === 0 && av.checked_at && !av.error && <p>{t("No newer version.")}</p>}
            <ul className="sup-versions">
                {(av.versions || []).map((v) => {
                    const running = dl.state === "running" && dl.version === v.version;
                    return (
                        <li key={v.version}>
                            <div className="sup-vhead">
                                <b>{t("Version {{v}}", { v: n(v.version) })}</b>
                                <span className="bkm-sub">{[v.released ? formatDate(v.released) : null, v.size ? bytes(v.size) : null].filter(Boolean).join(" · ")}</span>
                                {have.has(v.version) ? <span className="bkm-pill bkm-pill-ok">{t("Downloaded")}</span> : (
                                    <button type="button" className="bkm-btn" disabled={running || busy === `dl-${v.version}`}
                                            onClick={() => act(`dl-${v.version}`, api.post("/api/software-update/download", { version: v.version }))}>
                                        {dl.version === v.version && ["interrupted", "failed"].includes(dl.state) ? t("Resume the download") : t("Download")}
                                    </button>
                                )}
                            </div>
                            {dl.version === v.version && dl.state && dl.state !== "done" && <DownloadState dl={dl} />}
                            {v.notes && <details><summary>{t("What is new")}</summary><ReleaseNotes text={v.notes} /></details>}
                        </li>
                    );
                })}
            </ul>
        </section>
    );
}

function DownloadState({ dl }) {
    const pct = dl.total ? Math.round((dl.done / dl.total) * 100) : 0;
    if (dl.state === "running") {
        return (<><div className="rep-prog"><i style={{ width: `${Math.max(pct, 3)}%` }} /></div>
            <span className="bkm-sub">{t("Downloading: {{done}} of {{total}}", { done: bytes(dl.done || 0), total: dl.total ? bytes(dl.total) : "—" })}</span></>);
    }
    if (dl.state === "verifying") return <span className="bkm-sub">{t("Downloaded; checking the package…")}</span>;
    if (dl.state === "interrupted") return <span className="bkm-sub bkm-orange">{t("The download stopped; it continues where it stopped.")}</span>;
    return <span className="bkm-sub bkm-red">{tb(dl.error || "")}</span>;
}

function Offline({ s, upload, onFile }) {
    const input = useRef(null);
    return (
        <section className="bkm-card">
            <h2>{t("Offline (no internet access)")}</h2>
            <ol className="sup-howto">
                <li>{t("On a computer with internet access, open the release page and download the .ngcupd file of the version:")}
                    <div className="sup-url sup-ltr">{s.release_page}</div>
                    <a href={s.release_page} target="_blank" rel="noreferrer">{t("Open the release page")}</a></li>
                <li>{t("Bring the file to a computer that reaches this appliance and upload it here. It is checked against NGCorion's signature; a changed or foreign file is refused.")}</li>
            </ol>
            <div className="sup-drop" onDragOver={(e) => e.preventDefault()}
                 onDrop={(e) => { e.preventDefault(); onFile(e.dataTransfer.files?.[0]); }}>
                <input ref={input} type="file" accept=".ngcupd" hidden onChange={(e) => onFile(e.target.files?.[0])} />
                <button type="button" className="bkm-btn" onClick={() => input.current?.click()}>{t("Choose the package file…")}</button>
                <span className="bkm-sub">{t("or drop it here")}</span>
            </div>
            {upload && (
                <div>
                    <b className="sup-ltr">{upload.name}</b>
                    {upload.error ? <div className="bkm-note bkm-note-error">{upload.error}</div> : (
                        <><div className="rep-prog"><i style={{ width: `${Math.max(upload.pct, 3)}%` }} /></div>
                            <span className="bkm-sub">{t("Uploading: {{pct}}%", { pct: n(upload.pct) })}</span></>
                    )}
                </div>
            )}
        </section>
    );
}

function Packages({ s, busy, act, onInstall }) {
    const pkgs = s.packages || [];
    const inst = s.installer || {};
    const blocked = !s.appliance || !inst.alive || Boolean(s.pending) || ["running", "scheduled"].includes(inst.state);
    return (
        <section className="bkm-card">
            <h2>{t("Packages on this server")}</h2>
            {pkgs.length === 0 ? <p className="bkm-sub">{t("No package yet: download a version above or upload a package file.")}</p> : (
                <div className="sup-table-wrap">
                    <table className="bkm-table">
                        <thead><tr><th>{t("Version")}</th><th>{t("Size")}</th><th>{t("Check")}</th><th /></tr></thead>
                        <tbody>
                            {pkgs.map((p) => (
                                <tr key={p.name}>
                                    <td><b className="sup-ltr">{p.version ? n(p.version) : p.name}</b>{p.released && <div className="bkm-sub">{formatDate(p.released)}</div>}</td>
                                    <td>{bytes(p.size)}</td>
                                    <td>{p.state === "verified" ? <span className="bkm-pill bkm-pill-ok">{t("Signature and contents verified")}</span>
                                        : p.state === "verifying" ? <span className="bkm-pill bkm-pill-run">{t("Checking: {{pct}}%", { pct: n(p.progress || 0) })}</span>
                                            : p.state === "invalid" ? <><span className="bkm-pill bkm-pill-bad">{t("Refused")}</span><div className="bkm-sub bkm-red">{tb(p.error || "")}</div></>
                                                : <span className="bkm-pill">{t("Not checked")}</span>}</td>
                                    <td className="sup-actions">
                                        {p.state === "verified" && (
                                            <button type="button" className="bkm-btn bkm-btn-primary" disabled={blocked || !s.license_valid}
                                                    onClick={() => onInstall(p)}>{t("Install…")}</button>
                                        )}
                                        {p.state !== "verifying" && p.state !== "verified" && (
                                            <button type="button" className="bkm-btn" disabled={busy === `v-${p.name}`}
                                                    onClick={() => act(`v-${p.name}`, api.post(`/api/software-update/packages/${p.name}/verify`))}>{t("Check again")}</button>
                                        )}
                                        <button type="button" className="bkm-btn" disabled={busy === `d-${p.name}`}
                                                onClick={() => act(`d-${p.name}`, api.delete(`/api/software-update/packages/${p.name}`))}>{t("Delete")}</button>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </section>
    );
}

function History({ s, onRollback }) {
    const items = s.history || [];
    const back = s.installer?.rollback_to;
    return (
        <section className="bkm-card">
            <div className="sup-row">
                <h2>{t("Update history")}</h2>
                {back && s.installer?.state !== "running" && (
                    <button type="button" className="bkm-btn" onClick={onRollback}>{t("Go back to version {{v}}…", { v: n(back) })}</button>
                )}
            </div>
            {items.length === 0 ? <p className="bkm-sub">{t("No update has been installed on this appliance yet.")}</p> : (
                <div className="sup-table-wrap">
                    <table className="bkm-table">
                        <thead><tr><th>{t("When")}</th><th>{t("Change")}</th><th>{t("Result")}</th><th>{t("By")}</th></tr></thead>
                        <tbody>
                            {items.map((h) => {
                                const [label, cls] = RESULT[h.result] || [h.result, ""];
                                return (
                                    <tr key={`${h.id}-${h.finished}`}>
                                        <td>{formatDateTime(h.finished || h.started)}</td>
                                        <td><span className="sup-ltr">{n(h.from)} → {n(h.to)}</span>{h.action === "rollback" && <div className="bkm-sub">{t("Going back")}</div>}</td>
                                        <td>{h.action === "rollback" && h.result === "rolled_back"
                                            ? <span className="bkm-pill bkm-pill-ok">{t("Back to the previous version")}</span>
                                            : <span className={`bkm-pill ${cls}`}>{label}</span>}
                                            {h.result !== "done" && h.message && <div className="bkm-sub">{tb(h.message)}</div>}</td>
                                        <td>{h.by || "—"}</td>
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}
        </section>
    );
}

function InstallModal({ s, pkg, onClose, onDone }) {
    const [when, setWhen] = useState("now");
    const [at, setAt] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const submit = () => {
        setBusy(true);
        setError(null);
        const body = { package: pkg.name, at: when === "later" && at ? new Date(at).toISOString() : null };
        api.post("/api/software-update/install", body).then(onDone)
            .catch((e) => setError(errorText(e, t("The request failed")))).finally(() => setBusy(false));
    };
    return (
        <div className="alr-modal-wrap sup-modal-wrap" role="dialog" aria-modal="true" aria-labelledby="sup-install-title">
            <div className="alr-modal sup-modal">
                <h2 id="sup-install-title">{t("Install version {{v}}", { v: n(pkg.version) })}</h2>
                <p><span className="sup-ltr">{n(s.version)} → {n(pkg.version)}</span></p>
                <ul className="sup-facts">
                    <li>{t("NGCorion stops and restarts; users are signed out. It usually takes 5 to 15 minutes.")}</li>
                    <li>{t("The database and settings are backed up first. If the new version does not come up, the previous one is restored automatically.")}</li>
                    <li>{t("Running audits and scans are interrupted: choose a quiet time.")}</li>
                </ul>
                {pkg.notes && <details open><summary>{t("What is new")}</summary><ReleaseNotes text={pkg.notes} /></details>}
                <fieldset className="sup-when">
                    <legend>{t("When")}</legend>
                    <label><input type="radio" checked={when === "now"} onChange={() => setWhen("now")} /> {t("Now")}</label>
                    <label><input type="radio" checked={when === "later"} onChange={() => setWhen("later")} /> {t("At a time")}</label>
                    {when === "later" && <input type="datetime-local" value={at} onChange={(e) => setAt(e.target.value)} aria-label={t("Time of the update")} />}
                </fieldset>
                {error && <div className="bkm-note bkm-note-error" role="alert">{error}</div>}
                <div className="bkm-row-gap sup-modal-actions">
                    <button type="button" className="bkm-btn" onClick={onClose}>{t("Cancel")}</button>
                    <button type="button" className="bkm-btn bkm-btn-primary" disabled={busy || (when === "later" && !at)} onClick={submit}>
                        {when === "now" ? t("Install now") : t("Schedule the update")}
                    </button>
                </div>
            </div>
        </div>
    );
}

function RollbackModal({ s, onClose, onDone }) {
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const back = s.installer?.rollback_to;
    const submit = () => {
        setBusy(true);
        api.post("/api/software-update/rollback").then(onDone)
            .catch((e) => setError(errorText(e, t("The request failed")))).finally(() => setBusy(false));
    };
    return (
        <div className="alr-modal-wrap sup-modal-wrap" role="dialog" aria-modal="true" aria-labelledby="sup-back-title">
            <div className="alr-modal sup-modal">
                <h2 id="sup-back-title">{t("Go back to version {{v}}", { v: n(back) })}</h2>
                <ul className="sup-facts">
                    <li>{t("The version, its files and the database return to their state before the last update.")}</li>
                    <li><b>{t("Everything changed since that update is lost: audits, assets, settings.")}</b></li>
                    <li>{t("NGCorion restarts; users are signed out.")}</li>
                </ul>
                {error && <div className="bkm-note bkm-note-error" role="alert">{error}</div>}
                <div className="bkm-row-gap sup-modal-actions">
                    <button type="button" className="bkm-btn" onClick={onClose}>{t("Cancel")}</button>
                    <button type="button" className="bkm-btn bkm-btn-danger" disabled={busy} onClick={submit}>{t("Go back")}</button>
                </div>
            </div>
        </div>
    );
}
