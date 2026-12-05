/**
 * Scheduled discoveries and audits: list, create, edit, enable, run now and run history. Audit
 * credentials entered here are stored encrypted by the backend and never shown again.
 */
import { useEffect, useMemo, useState } from "react";
import { useDispatch, useSelector } from "react-redux";
import {
    fetchScheduledJobs,
    createScheduledJob,
    updateScheduledJob,
    deleteScheduledJob,
    runScheduledJobNow,
    fetchJobRuns,
    clearMessages,
} from "../../store/schedulingSlice.jsx";
import { fetchAssets } from "../../store/assetSlice.jsx";
import { usePermission } from "../../hooks/usePermission";
import { AccessDenied } from "../routePages.jsx";
import api from "../../config/api.js";
import { FAMILY_LABELS } from "../Backup/restoreConstants.js";
import "../../assets/Scheduling.css";
import { n, t as tr } from "../../i18n";
import { tb } from "../../i18n/backendText.js";
import { formatDateTime } from "../../utils/dates.js";

const DAY_NAMES = [tr("Monday"), tr("Tuesday"), tr("Wednesday"), tr("Thursday"), tr("Friday"), tr("Saturday"), tr("Sunday")];

// Windows Server roles connect like Windows Server itself.
const WINRM_FIELDS = [
    { key: "windows_username", label: tr("Windows Username"), type: "text", required: true },
    { key: "windows_password", label: tr("Windows Password"), type: "password", required: true },
    { key: "winrm_port", label: tr("WinRM Port"), type: "number", default: 5985 },
];

const SSH_ONLY_FIELDS = [
    { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
    { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
    { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
];

const SSH_SUDO_FIELDS = [
    { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
    { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
    { key: "sudo_password", label: tr("Sudo Password (optional)"), type: "password" },
    { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
];

const TECH_FIELDS = {
    cisco: [
        { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
        { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
        { key: "ssh_secret", label: tr("Enable Secret (optional)"), type: "password" },
        { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
    ],
    fortinet: [
        { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
        { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
        { key: "vdom", label: tr("VDOM (optional)"), type: "text" },
        { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
    ],
    linux: [
        { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
        { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
        { key: "sudo_password", label: tr("Sudo Password (optional)"), type: "password" },
        { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
    ],
    apache: [
        { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
        { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
        { key: "sudo_password", label: tr("Sudo Password (optional)"), type: "password" },
        { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
    ],
    tomcat: [
        { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
        { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
        { key: "sudo_password", label: tr("Sudo Password (optional)"), type: "password" },
        { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
    ],
    mongodb: [
        { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
        { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
        { key: "sudo_password", label: tr("Sudo Password (optional)"), type: "password" },
        { key: "mongo_username", label: tr("MongoDB Username (optional)"), type: "text" },
        { key: "mongo_password", label: tr("MongoDB Password (optional)"), type: "password" },
        { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
    ],
    mssql: [
        { key: "mssql_username", label: tr("SQL Server Login"), type: "text", required: true },
        { key: "mssql_password", label: tr("SQL Server Password"), type: "password", required: true },
        { key: "mssql_port", label: tr("Port"), type: "number", default: 1433 },
    ],
    windows: [
        { key: "windows_username", label: tr("Windows Username"), type: "text", required: true },
        { key: "windows_password", label: tr("Windows Password"), type: "password", required: true },
        { key: "winrm_port", label: tr("WinRM Port"), type: "number", default: 5985 },
    ],
    sharepoint: WINRM_FIELDS,
    active_directory: WINRM_FIELDS,
    dns_server: WINRM_FIELDS,
    dhcp_server: WINRM_FIELDS,
    iis: WINRM_FIELDS,
    exchange: WINRM_FIELDS,
    docker: SSH_SUDO_FIELDS,
    kubernetes: SSH_SUDO_FIELDS,
    nginx: SSH_SUDO_FIELDS,
    sophos: [
        { key: "sophos_username", label: tr("API Username"), type: "text", required: true },
        { key: "sophos_password", label: tr("API Password"), type: "password", required: true },
        { key: "sophos_port", label: tr("API Port"), type: "number", default: 4444 },
    ],
    vcenter: SSH_ONLY_FIELDS,
    esxi: [
        { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true, default: "root" },
        { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
        { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
    ],
    mysql: [
        ...SSH_SUDO_FIELDS,
        { key: "mysql_username", label: tr("MySQL Username"), type: "text", default: "root" },
        { key: "mysql_password", label: tr("MySQL Password"), type: "password", required: true },
        { key: "mysql_port", label: tr("MySQL Port"), type: "number", default: 3306 },
    ],
    junos: SSH_ONLY_FIELDS,
    panos: SSH_ONLY_FIELDS,
    bigip: SSH_ONLY_FIELDS,
    gaia: SSH_ONLY_FIELDS,
    huawei: SSH_ONLY_FIELDS,
    h3c: SSH_ONLY_FIELDS,
    mikrotik: SSH_ONLY_FIELDS,
    nxos: [
        { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
        { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
        { key: "ssh_secret", label: tr("Enable Secret (optional)"), type: "password" },
        { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
    ],
    iosxr: [
        { key: "ssh_username", label: tr("SSH Username"), type: "text", required: true },
        { key: "ssh_password", label: tr("SSH Password"), type: "password", required: true },
        { key: "ssh_secret", label: tr("Enable Secret (optional)"), type: "password" },
        { key: "ssh_port", label: tr("SSH Port"), type: "number", default: 22 },
    ],
    mariadb: [
        ...SSH_SUDO_FIELDS,
        { key: "mariadb_username", label: tr("MariaDB Username"), type: "text", default: "root" },
        { key: "mariadb_password", label: tr("MariaDB Password"), type: "password", required: true },
        { key: "mariadb_port", label: tr("MariaDB Port"), type: "number", default: 3306 },
    ],
    oracle: [
        ...SSH_SUDO_FIELDS,
        { key: "oracle_username", label: tr("Oracle Username"), type: "text", required: true },
        { key: "oracle_password", label: tr("Oracle Password"), type: "password", required: true },
        { key: "oracle_service", label: tr("Service Name"), type: "text", default: "ORCL" },
        { key: "oracle_port", label: tr("Listener Port"), type: "number", default: 1521 },
    ],
    postgresql: [
        ...SSH_SUDO_FIELDS,
        { key: "pg_username", label: tr("PostgreSQL Role"), type: "text", default: "postgres" },
        { key: "pg_password", label: tr("PostgreSQL Password"), type: "password", required: true },
        { key: "pg_port", label: tr("PostgreSQL Port"), type: "number", default: 5432 },
    ],
    redis: [
        ...SSH_SUDO_FIELDS,
        { key: "redis_username", label: tr("ACL User"), type: "text", required: false },
        { key: "redis_password", label: tr("Redis Password"), type: "password", required: false },
        { key: "redis_port", label: tr("Redis Port"), type: "number", default: 6379 },
    ],
};

const TECH_LABELS = { active_directory: "Active Directory", dns_server: "Windows DNS Server", dhcp_server: "Windows DHCP Server", iis: "IIS 10", exchange: "Microsoft Exchange Server", docker: "Docker", kubernetes: "Kubernetes", nxos: "Cisco NX-OS", iosxr: "Cisco IOS XR", junos: "Juniper Junos", panos: "Palo Alto PAN-OS", bigip: "F5 BIG-IP", gaia: "Check Point Gaia", huawei: "Huawei VRP", h3c: "H3C Comware", mikrotik: "MikroTik RouterOS", mysql: "MySQL 8", mariadb: "MariaDB", oracle: "Oracle Database", postgresql: "PostgreSQL", redis: "Redis", esxi: "VMware ESXi", vcenter: "VMware vCenter", nginx: "NGINX", sophos: "Sophos Firewall" };

const RECURRENCE_LABELS = { once: tr("Once"), hourly: tr("Hourly"), daily: tr("Daily"), weekly: tr("Weekly") };

const emptyForm = {
    job_name: "",
    job_type: "discovery",
    recurrence: "daily",
    hour: 2,
    minute: 0,
    day_of_week: 0,
    target: "",
    scan_type: "well_known_ports",
    ports: "",
    protocol: "TCP",
    technology: "cisco",
    asset_id: "",
    audit_params: {},
    // audit of a whole asset group with a credential profile (instead of one asset and typed credentials)
    target_kind: "asset",
    group_id: "",
    credential_profile_id: "",
    concurrency: 10,
    audit_profile: "",
};

const runStatusLabel = (status) => ({ success: tr("Success"), failed: tr("Failed"), running: tr("Running") }[status] || status);

const scheduleSummary = (job) => {
    const hh = n(String(job.hour ?? 0).padStart(2, "0"));
    const mm = n(String(job.minute ?? 0).padStart(2, "0"));
    if (job.recurrence === "hourly") return tr("Every hour at :{{mm}}", { mm });
    if (job.recurrence === "weekly") return tr("Weekly on {{value}} at {{hh}}:{{mm}}", { value: DAY_NAMES[job.day_of_week ?? 0], hh, mm });
    if (job.recurrence === "once") return tr("Once at {{hh}}:{{mm}}", { hh, mm });
    return tr("Daily at {{hh}}:{{mm}}", { hh, mm });
};

export const ScheduledJobsPage = ({ jobType, footer = null }) => {
    const dispatch = useDispatch();
    const canReadDiscovery = usePermission("asset_auto_discovery", "read");
    const canReadAuditing = usePermission("auditing", "read");
    const canWriteDiscovery = usePermission("asset_auto_discovery", "write");
    const canWriteAuditing = usePermission("auditing", "write");
    const canUseProfiles = usePermission("credential_profiles", "read");
    const canReadBackup = usePermission("backup", "read");
    const canWriteBackup = usePermission("backup", "write");
    const isBackup = jobType === "backup";

    const canRead = { discovery: canReadDiscovery, audit: canReadAuditing, backup: canReadBackup }[jobType];
    const canWrite = { discovery: canWriteDiscovery, audit: canWriteAuditing, backup: canWriteBackup }[jobType];
    const pageTitle = { discovery: tr("Schedule Discovery"), audit: tr("Schedule Auditing"),
                        backup: tr("Backup schedules") }[jobType];
    // a backup schedule always covers an asset group, signing in with a credential profile
    const newForm = () => ({ ...emptyForm, job_type: jobType, ...(isBackup ? { technology: "cisco", target_kind: "group" } : {}) });

    const { jobs, runsByJobId, isLoading, isSaving, error, successMessage } = useSelector((state) => state.scheduling);
    const { assets } = useSelector((state) => state.assets);

    const [showCreate, setShowCreate] = useState(false);
    const [form, setForm] = useState(newForm);
    const [historyJobId, setHistoryJobId] = useState(null);
    const [groups, setGroups] = useState([]);
    const [profiles, setProfiles] = useState([]);
    const [profileKinds, setProfileKinds] = useState({});

    // Groups and credential profiles for "audit a whole group"; only when the user may use profiles.
    useEffect(() => {
        if (jobType === "discovery" || !canUseProfiles || !showCreate) return;
        api.get("/api/asset-groups").then(({ data }) => setGroups(data)).catch(() => setGroups([]));
        api.get("/api/credential-profiles").then(({ data }) => setProfiles(data)).catch(() => setProfiles([]));
        api.get("/api/credential-profiles/technologies").then(({ data }) => setProfileKinds(data)).catch(() => setProfileKinds({}));
    }, [jobType, canUseProfiles, showCreate]);
    const fittingProfiles = useMemo(
        () => profiles.filter((p) => p.kind === (isBackup ? "ssh" : profileKinds[form.technology])),
        [profiles, profileKinds, form.technology, isBackup]);

    useEffect(() => {
        if (canRead) {
            dispatch(fetchScheduledJobs());
            dispatch(fetchAssets());
        }
    }, [dispatch, canRead]);

    useEffect(() => {
        if (!error && !successMessage) return;
        const timer = setTimeout(() => dispatch(clearMessages()), 5000);
        return () => clearTimeout(timer);
    }, [error, successMessage, dispatch]);

    if (!canRead) {
        return <AccessDenied menuName={pageTitle} />;
    }

    const visibleJobs = jobs.filter((j) => j.job_type === jobType);

    const handleCreate = () => {
        const payload = { ...form };
        if (form.job_type === "discovery") {
            // a discovery has none of the audit fields; the empty ones ("" for a group or a profile) were
            // refused by the API as not a number
            payload.audit_params = undefined;
            payload.technology = undefined;
            payload.asset_id = undefined;
            delete payload.target_kind;
            payload.group_id = undefined;
            payload.credential_profile_id = undefined;
            payload.concurrency = undefined;
            payload.audit_profile = undefined;
            payload.ports = form.ports.trim() || undefined;
        } else {
            payload.target = undefined;
            payload.scan_type = undefined;
            payload.ports = undefined;
            payload.protocol = undefined;
            const byGroup = form.target_kind === "group" || isBackup;
            delete payload.target_kind;
            if (byGroup) {
                payload.asset_id = undefined;
                payload.audit_params = undefined;
                payload.group_id = Number(form.group_id);
                payload.credential_profile_id = Number(form.credential_profile_id);
                payload.concurrency = Number(form.concurrency) || 10;
                payload.audit_profile = form.audit_profile || undefined;
                if (payload.recurrence !== "weekly") payload.day_of_week = undefined;
                dispatch(createScheduledJob(payload));
                setShowCreate(false);
                setForm(newForm());
                return;
            }
            payload.group_id = undefined;
            payload.credential_profile_id = undefined;
            payload.concurrency = undefined;
            payload.audit_profile = undefined;
            payload.asset_id = Number(form.asset_id) || undefined;
            const fields = TECH_FIELDS[form.technology] || [];
            const params = {};
            fields.forEach((f) => {
                const v = form.audit_params[f.key];
                if (v !== undefined && v !== "") params[f.key] = f.type === "number" ? Number(v) : v;
            });
            payload.audit_params = params;
        }
        if (payload.recurrence !== "weekly") payload.day_of_week = undefined;
        dispatch(createScheduledJob(payload));
        setShowCreate(false);
        setForm(newForm());
    };

    const handleToggleEnabled = (job) => {
        dispatch(updateScheduledJob({ jobId: job.id, data: { enabled: !job.enabled } })).then(() => dispatch(fetchScheduledJobs()));
    };

    const handleDelete = (job) => {
        if (window.confirm(tr("Delete scheduled job \"{{job_name}}\"?", { job_name: job.job_name }))) {
            dispatch(deleteScheduledJob(job.id));
        }
    };

    const handleRunNow = (job) => {
        dispatch(runScheduledJobNow(job.id)).then(() => dispatch(fetchScheduledJobs()));
    };

    const handleViewHistory = (job) => {
        setHistoryJobId(job.id);
        dispatch(fetchJobRuns(job.id));
    };

    const auditTechFields = TECH_FIELDS[form.technology] || [];

    return (
        <div className="sched-container">
            <div className="sched-toolbar">
                <h2 className="sched-page-title">{pageTitle}</h2>
                <button className="sched-btn sched-btn-primary" onClick={() => setShowCreate(true)}>
                    <i className="fa-solid fa-plus" /> {" "}{tr("New Schedule")}
                </button>
            </div>

            {(error || successMessage) && (
                <div className={`sched-toast ${error ? "sched-toast-error" : "sched-toast-success"}`}>{error || successMessage}</div>
            )}

            <div className="sched-table-container">
                {isLoading ? (
                    <div className="sched-empty">{tr("Loading scheduled jobs…")}</div>
                ) : visibleJobs.length === 0 ? (
                    <div className="sched-empty">
                        {jobType === "backup"
                            ? tr("No scheduled backups yet. Click \"New Schedule\" to automate one.")
                            : jobType === "discovery"
                            ? tr("No scheduled discovery scans yet. Click \"New Schedule\" to automate one.")
                            : tr("No scheduled audits yet. Click \"New Schedule\" to automate one.")}
                    </div>
                ) : (
                    <table className="sched-table">
                        <thead>
                            <tr>
                                <th>{tr("Name")}</th>
                                <th>{tr("Type")}</th>
                                <th>{tr("Schedule")}</th>
                                <th>{tr("Next run")}</th>
                                <th>{tr("Last run")}</th>
                                <th>{tr("Enabled")}</th>
                                <th>{tr("Actions")}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {visibleJobs.map((job) => (
                                <tr key={job.id}>
                                    <td className="sched-cell-strong">{job.job_name}</td>
                                    <td>
                                        {job.job_type === "discovery" ? tr("Discovery")
                                            : job.job_type === "backup"
                                            ? tr("Configuration backup ({{technology}} — {{group}}, profile {{profile}})", { technology: FAMILY_LABELS[job.technology] || job.technology, group: job.group_name || "", profile: job.credential_profile_name || "" })
                                            : job.group_id
                                            ? tr("Group audit ({{technology}} — {{group}}, profile {{profile}})", { technology: job.technology, group: job.group_name || "", profile: job.credential_profile_name || "" })
                                            : tr("Audit ({{technology}}{{value}})", { technology: job.technology, value: job.asset_name ? ` — ${job.asset_name}` : "" })}
                                    </td>
                                    <td>{scheduleSummary(job)}</td>
                                    <td>{formatDateTime(job.next_run_at)}</td>
                                    <td>
                                        {job.last_run_at ? (
                                            <span className={`sched-badge ${job.last_run_status === "success" ? "sched-badge-success" : "sched-badge-failed"}`}>
                                                {runStatusLabel(job.last_run_status)}
                                            </span>
                                        ) : (
                                            tr("Never")
                                        )}
                                    </td>
                                    <td>
                                        <label className="sched-switch">
                                            <input type="checkbox" checked={job.enabled} onChange={() => handleToggleEnabled(job)} />
                                            <span className="sched-switch-slider" />
                                        </label>
                                    </td>
                                    <td>
                                        <div className="sched-row-actions">
                                            <button className="sched-link-btn" onClick={() => handleRunNow(job)}>{tr("Run now")}</button>
                                            <button className="sched-link-btn" onClick={() => handleViewHistory(job)}>{tr("History")}</button>
                                            <button className="sched-link-btn sched-link-btn-muted" onClick={() => handleDelete(job)}>{tr("Delete")}</button>
                                        </div>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                )}
            </div>
            {footer}

            {showCreate && (
                <div className="sched-modal-backdrop" onClick={() => setShowCreate(false)}>
                    <div className="sched-modal" onClick={(e) => e.stopPropagation()}>
                        <h3>{{ discovery: tr("New scheduled discovery scan"), audit: tr("New scheduled audit"), backup: tr("New scheduled backup") }[jobType]}</h3>

                        <div className="sched-field">
                            <label>{tr("Job name")}</label>
                            <input value={form.job_name} onChange={(e) => setForm({ ...form, job_name: e.target.value })} />
                        </div>

                        {form.job_type === "discovery" ? (
                            <>
                                <div className="sched-field">
                                    <label>{tr("Target (IP / CIDR / range)")}</label>
                                    <input placeholder="192.168.1.0/24" value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })} />
                                </div>
                                <div className="sched-field">
                                    <label>{tr("Scan type")}</label>
                                    <select value={form.scan_type} onChange={(e) => setForm({ ...form, scan_type: e.target.value })}>
                                        <option value="well_known_ports">{tr("Well-known ports")}</option>
                                        <option value="all_ports">{tr("All ports")}</option>
                                        <option value="custom_ports">{tr("Custom ports")}</option>
                                    </select>
                                </div>
                                {form.scan_type === "custom_ports" && (
                                    <div className="sched-field">
                                        <label>{tr("Ports")}</label>
                                        <input placeholder="80,443,8080" value={form.ports} onChange={(e) => setForm({ ...form, ports: e.target.value })} />
                                    </div>
                                )}
                            </>
                        ) : isBackup ? (
                            <>
                                <div className="sched-field">
                                    <label>{tr("Device type")}</label>
                                    <select value={form.technology} onChange={(e) => setForm({ ...form, technology: e.target.value })}>
                                        {Object.entries(FAMILY_LABELS).map(([k, label]) => <option key={k} value={k}>{label}</option>)}
                                    </select>
                                </div>
                                <div className="sched-field">
                                    <label>{tr("Asset group")}</label>
                                    <select value={form.group_id} onChange={(e) => setForm({ ...form, group_id: e.target.value })}>
                                        <option value="">{tr("— Select a group —")}</option>
                                        {groups.map((g) => <option key={g.id} value={g.id}>{g.name} ({g.asset_count})</option>)}
                                    </select>
                                </div>
                                <div className="sched-field">
                                    <label>{tr("Credential profile")}</label>
                                    <select value={form.credential_profile_id} onChange={(e) => setForm({ ...form, credential_profile_id: e.target.value })}>
                                        <option value="">{fittingProfiles.length ? tr("— Select a profile —") : tr("No profile of this kind — ask an administrator")}</option>
                                        {fittingProfiles.map((p) => <option key={p.id} value={p.id}>{p.name} · {p.username}</option>)}
                                    </select>
                                </div>
                                <div className="sched-field">
                                    <label>{tr("Devices backed up at the same time")}</label>
                                    <input type="number" min={1} max={50} value={form.concurrency}
                                           onChange={(e) => setForm({ ...form, concurrency: e.target.value })} />
                                </div>
                                {!canUseProfiles && <p className="sched-modal-hint">{tr("Scheduling a backup needs permission to use credential profiles. Ask an administrator.")}</p>}
                                <p className="sched-modal-hint">
                                    {tr("Each run backs up every device in the group. An unchanged configuration is not stored again; a changed one is kept as a new version, compared with the previous one, and raises the alert \"Configuration changed outside NGCorion\" unless NGCorion made the change.")}
                                </p>
                            </>
                        ) : (
                            <>
                                <div className="sched-field">
                                    <label>{tr("Technology")}</label>
                                    <select
                                        value={form.technology}
                                        onChange={(e) => setForm({ ...form, technology: e.target.value, audit_params: {} })}
                                    >
                                        {Object.keys(TECH_FIELDS).map((t) => (
                                            <option key={t} value={t}>{TECH_LABELS[t] || t}</option>
                                        ))}
                                    </select>
                                </div>
                                {canUseProfiles && (
                                    <div className="sched-field">
                                        <label>{tr("What to audit")}</label>
                                        <select value={form.target_kind} onChange={(e) => setForm({ ...form, target_kind: e.target.value })}>
                                            <option value="asset">{tr("One asset, with the credentials typed here")}</option>
                                            <option value="group">{tr("An asset group, with a credential profile")}</option>
                                        </select>
                                    </div>
                                )}
                                {form.target_kind === "group" ? (
                                    <>
                                        <div className="sched-field">
                                            <label>{tr("Asset group")}</label>
                                            <select value={form.group_id} onChange={(e) => setForm({ ...form, group_id: e.target.value })}>
                                                <option value="">{tr("— Select a group —")}</option>
                                                {groups.map((g) => <option key={g.id} value={g.id}>{g.name} ({g.asset_count})</option>)}
                                            </select>
                                        </div>
                                        <div className="sched-field">
                                            <label>{tr("Credential profile")}</label>
                                            <select value={form.credential_profile_id} onChange={(e) => setForm({ ...form, credential_profile_id: e.target.value })}>
                                                <option value="">{fittingProfiles.length ? tr("— Select a profile —") : tr("No profile of this kind — ask an administrator")}</option>
                                                {fittingProfiles.map((p) => <option key={p.id} value={p.id}>{p.name} · {p.username}</option>)}
                                            </select>
                                        </div>
                                        <div className="sched-field">
                                            <label>{tr("Benchmark profile")}</label>
                                            <select value={form.audit_profile} onChange={(e) => setForm({ ...form, audit_profile: e.target.value })}>
                                                <option value="">{tr("The technology's default")}</option>
                                                <option value="L1">{tr("Level 1")}</option>
                                                <option value="FULL">{tr("Full (Level 1 and 2)")}</option>
                                            </select>
                                        </div>
                                        <div className="sched-field">
                                            <label>{tr("Assets audited at the same time")}</label>
                                            <input type="number" min={1} max={50} value={form.concurrency}
                                                   onChange={(e) => setForm({ ...form, concurrency: e.target.value })} />
                                        </div>
                                        <p className="sched-modal-hint">
                                            {tr("Each run audits every asset in the group at that moment (a dynamic group picks up new matching assets). No credentials are stored in the schedule: it signs in with the credential profile.")}
                                        </p>
                                    </>
                                ) : (<>
                                <div className="sched-field">
                                    <label>{tr("Asset")}</label>
                                    <select value={form.asset_id} onChange={(e) => setForm({ ...form, asset_id: e.target.value })}>
                                        <option value="">{tr("— Select an asset —")}</option>
                                        {assets.map((a) => (
                                            <option key={a.id} value={a.id}>{a.asset_name}</option>
                                        ))}
                                    </select>
                                </div>
                                {auditTechFields.map((f) => (
                                    <div className="sched-field" key={f.key}>
                                        <label>{f.label}</label>
                                        <input
                                            type={f.type}
                                            placeholder={f.default !== undefined ? String(f.default) : ""}
                                            value={form.audit_params[f.key] ?? ""}
                                            onChange={(e) =>
                                                setForm({ ...form, audit_params: { ...form.audit_params, [f.key]: e.target.value } })
                                            }
                                        />
                                    </div>
                                ))}
                                <p className="sched-modal-hint">
                                    {tr("Credentials are stored encrypted at rest so this job can run unattended - the one exception to this app's usual \"never stored\" rule, same as NOC's SNMP credentials.")}
                                </p>
                                </>)}
                            </>
                        )}

                        <div className="sched-field">
                            <label>{tr("Recurrence")}</label>
                            <select value={form.recurrence} onChange={(e) => setForm({ ...form, recurrence: e.target.value })}>
                                {Object.entries(RECURRENCE_LABELS).map(([k, v]) => (
                                    <option key={k} value={k}>{v}</option>
                                ))}
                            </select>
                        </div>
                        {form.recurrence !== "hourly" && (
                            <div className="sched-field">
                                <label>{tr("Time of day (hour)")}</label>
                                <input type="number" min={0} max={23} value={form.hour} onChange={(e) => setForm({ ...form, hour: Number(e.target.value) })} />
                            </div>
                        )}
                        <div className="sched-field">
                            <label>{tr("Minute")}</label>
                            <input type="number" min={0} max={59} value={form.minute} onChange={(e) => setForm({ ...form, minute: Number(e.target.value) })} />
                        </div>
                        {form.recurrence === "weekly" && (
                            <div className="sched-field">
                                <label>{tr("Day of week")}</label>
                                <select value={form.day_of_week} onChange={(e) => setForm({ ...form, day_of_week: Number(e.target.value) })}>
                                    {DAY_NAMES.map((d, i) => (
                                        <option key={d} value={i}>{d}</option>
                                    ))}
                                </select>
                            </div>
                        )}

                        <div className="sched-modal-actions">
                            <button className="sched-btn" onClick={() => setShowCreate(false)}>{tr("Cancel")}</button>
                            <button
                                className="sched-btn sched-btn-primary"
                                onClick={handleCreate}
                                disabled={
                                    isSaving ||
                                    !canWrite ||
                                    !form.job_name ||
                                    (form.job_type === "discovery" ? !form.target
                                        : isBackup ? (!form.group_id || !form.credential_profile_id)
                                        : form.target_kind === "group" ? (!form.group_id || !form.credential_profile_id) : !form.asset_id)
                                }
                            >
                                {tr("Create")}
                            </button>
                        </div>
                    </div>
                </div>
            )}

            {historyJobId !== null && (
                <div className="sched-modal-backdrop" onClick={() => setHistoryJobId(null)}>
                    <div className="sched-modal" onClick={(e) => e.stopPropagation()}>
                        <h3>{tr("Run history")}</h3>
                        {(runsByJobId[historyJobId] || []).length === 0 ? (
                            <div className="sched-empty">{tr("No runs yet.")}</div>
                        ) : (
                            <table className="sched-table">
                                <thead>
                                    <tr>
                                        <th>{tr("Started")}</th>
                                        <th>{tr("Status")}</th>
                                        <th>{tr("Message")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {(runsByJobId[historyJobId] || []).map((r) => (
                                        <tr key={r.id}>
                                            <td>{r.started_at ? formatDateTime(r.started_at) : "—"}</td>
                                            <td>
                                                <span className={`sched-badge ${r.status === "success" ? "sched-badge-success" : "sched-badge-failed"}`}>
                                                    {runStatusLabel(r.status)}
                                                </span>
                                            </td>
                                            <td dir="auto">{r.message ? tb(r.message) : "—"}</td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        )}
                        <div className="sched-modal-actions">
                            <button className="sched-btn" onClick={() => setHistoryJobId(null)}>{tr("Close")}</button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default ScheduledJobsPage;
