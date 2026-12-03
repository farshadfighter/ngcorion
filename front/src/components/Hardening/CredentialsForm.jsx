/**
 * Connection credential fields for the device family of a hardening run (SSH, enable secret,
 * WinRM, database, API); values live in component state only and are sent with the request.
 */
import {
    usesWinRM,
    isMssql,
    isSophos,
    needsSecret,
    isFortinet,
    isMongo,
    isMySQL,
    isMariaDB,
    isOracle,
    isPostgres,
    isRedis,
    needsSudo,
} from "./hardeningCredentials";
import { DEFAULT_WINRM_PORT } from "./winrmDefaults";
import { t } from "../../i18n";

// Shared credentials form used by HardenAllModal and FixSingleModal.
//
// Props:
//   deviceType            - device type string (drives which fields show)
//   value                 - credentials state object (see defaultCredentialsState)
//   onChange              - (e) => void, standard input change handler
//   errors                - { fieldName: message } map for inline validation
//   vdomEnabled           - bool, Fortinet "uses VDOMs" toggle
//   onVdomEnabledChange   - (bool) => void
//   vdomDiscovery         - redux vdomDiscovery slice ({ isDiscovering, vdoms, error })
//   onDetectVdoms         - () => void, triggers VDOM discovery
//   canDetectVdoms        - bool, whether discovery prerequisites are met

const inputStyle = {
    width: "450px",
    padding: "8px 12px",
    border: "1px solid #d1d5db",
    borderRadius: "6px",
    fontSize: "13px",
    color: "#111827",
    transition: "all 0.2s",
    background: "white",
};
const hintStyle = { fontSize: "12px", color: "#7f8c8d", display: "block", marginTop: "4px" };
const errorStyle = { fontSize: "12px", color: "#dc2626", display: "block", marginTop: "4px" };

const FieldError = ({ message }) => (message ? <span style={errorStyle}>{message}</span> : null);

export default function CredentialsForm({
    deviceType,
    value,
    onChange,
    errors = {},
    vdomEnabled = false,
    onVdomEnabledChange,
    vdomDiscovery,
    onDetectVdoms,
    canDetectVdoms = false,
}) {
    // ── Windows ──────────────────────────────────────────────────────────────
    if (usesWinRM(deviceType)) {
        return (
            <div className="hardening-ssh-form">
                <div className="hardening-form-group">
                    <label>{t("Windows Username")}<span className="hardening-required">*</span></label>
                    <input type="text" name="windows_username" value={value.windows_username} onChange={onChange} placeholder={t("Administrator or DOMAIN\\user")} autoComplete="username" style={inputStyle} />
                    <FieldError message={errors.windows_username} />
                </div>
                <div className="hardening-form-group">
                    <label>{t("Windows Password")}<span className="hardening-required">*</span></label>
                    <input type="password" name="windows_password" value={value.windows_password} onChange={onChange} placeholder={t("Windows admin password")} autoComplete="current-password" style={inputStyle} />
                    <FieldError message={errors.windows_password} />
                </div>
                <div className="hardening-form-group">
                    <label>{t("WinRM Port")}</label>
                    <input type="number" name="winrm_port" value={value.winrm_port} onChange={onChange} placeholder={DEFAULT_WINRM_PORT} autoComplete="off" style={inputStyle} />
                    <span style={hintStyle}>{t("Default: {{DEFAULT_WINRM_PORT}} (HTTP); use 5986 for HTTPS", { DEFAULT_WINRM_PORT })}</span>
                </div>
                <div className="hardening-form-group">
                    <label>{t("Transport")}</label>
                    <select name="transport" value={value.transport} onChange={onChange} style={inputStyle}>
                        <option value="ntlm">{t("NTLM")}</option>
                        <option value="kerberos">{t("Kerberos")}</option>
                        <option value="credssp">{t("CredSSP")}</option>
                        <option value="basic">{t("Basic")}</option>
                    </select>
                </div>
            </div>
        );
    }

    // ── Sophos Firewall (XML API) ────────────────────────────────────────────
    if (isSophos(deviceType)) {
        return (
            <div className="hardening-ssh-form">
                <div className="hardening-form-group">
                    <label>{t("API Username")}<span className="hardening-required">*</span></label>
                    <input type="text" name="sophos_username" value={value.sophos_username} onChange={onChange} placeholder={t("Administrator with API access")} autoComplete="username" style={inputStyle} />
                    <FieldError message={errors.sophos_username} />
                </div>
                <div className="hardening-form-group">
                    <label>{t("API Password")}<span className="hardening-required">*</span></label>
                    <input type="password" name="sophos_password" value={value.sophos_password} onChange={onChange} placeholder={t("API password")} autoComplete="current-password" style={inputStyle} />
                    <FieldError message={errors.sophos_password} />
                </div>
                <div className="hardening-form-group">
                    <label>{t("API Port")}</label>
                    <input type="number" name="sophos_port" value={value.sophos_port} onChange={onChange} placeholder="4444" autoComplete="off" style={inputStyle} />
                </div>
            </div>
        );
    }

    // ── MSSQL ────────────────────────────────────────────────────────────────
    if (isMssql(deviceType)) {
        return (
            <div className="hardening-ssh-form">
                <div className="hardening-form-group">
                    <label>{t("SQL Server Username")}<span className="hardening-required">*</span></label>
                    <input type="text" name="mssql_username" value={value.mssql_username} onChange={onChange} placeholder={t("sa or sysadmin account")} autoComplete="username" style={inputStyle} />
                    <FieldError message={errors.mssql_username} />
                </div>
                <div className="hardening-form-group">
                    <label>{t("SQL Server Password")}<span className="hardening-required">*</span></label>
                    <input type="password" name="mssql_password" value={value.mssql_password} onChange={onChange} placeholder={t("SQL Server password")} autoComplete="current-password" style={inputStyle} />
                    <FieldError message={errors.mssql_password} />
                </div>
                <div className="hardening-form-group">
                    <label>{t("SQL Server Port")}</label>
                    <input type="number" name="mssql_port" value={value.mssql_port} onChange={onChange} placeholder="1433" autoComplete="off" style={inputStyle} />
                </div>
            </div>
        );
    }

    // ── SSH-based: Linux, Cisco, Fortinet, Apache, MongoDB ───────────────────
    return (
        <div className="hardening-ssh-form">
            <div className="hardening-form-group">
                <label>{t("SSH Username")}<span className="hardening-required">*</span></label>
                <input type="text" name="ssh_username" value={value.ssh_username} onChange={onChange} placeholder={t("Enter SSH username")} autoComplete="username" style={inputStyle} />
                <FieldError message={errors.ssh_username} />
            </div>
            <div className="hardening-form-group">
                <label>{t("SSH Password")}<span className="hardening-required">*</span></label>
                <input type="password" name="ssh_password" value={value.ssh_password} onChange={onChange} placeholder={t("Enter SSH password")} autoComplete="current-password" style={inputStyle} />
                <FieldError message={errors.ssh_password} />
            </div>
            <div className="hardening-form-group">
                <label>{t("SSH Port")}</label>
                <input type="number" name="ssh_port" value={value.ssh_port} onChange={onChange} placeholder="22" min="1" max="65535" autoComplete="off" style={inputStyle} />
            </div>

            {/* Cisco: Enable Secret */}
            {needsSecret(deviceType) && (
                <div className="hardening-form-group">
                    <label>{t("Enable Password")}</label>
                    <input type="password" name="ssh_secret" value={value.ssh_secret} onChange={onChange} placeholder={t("Enter enable secret (optional)")} autoComplete="off" style={inputStyle} />
                    <span style={hintStyle}>{t("Required for privileged commands")}</span>
                </div>
            )}

            {/* Fortinet: VDOM discovery */}
            {isFortinet(deviceType) && (
                <div className="hardening-form-group">
                    <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer" }}>
                        <input
                            type="checkbox"
                            checked={vdomEnabled}
                            onChange={(e) => onVdomEnabledChange?.(e.target.checked)}
                            style={{ width: "16px", height: "16px", cursor: "pointer" }}
                        />
                        {t("This FortiGate uses VDOMs")}
                    </label>

                    {vdomEnabled && (
                        <div style={{ marginTop: "8px" }}>
                            <div style={{ display: "flex", gap: "8px", alignItems: "center", marginBottom: "6px" }}>
                                <button
                                    type="button"
                                    onClick={onDetectVdoms}
                                    disabled={vdomDiscovery?.isDiscovering || !canDetectVdoms}
                                    style={{
                                        padding: "6px 14px", fontSize: "13px", fontWeight: 600,
                                        background: "#2563eb", color: "white", border: "none",
                                        borderRadius: "6px", cursor: "pointer",
                                        opacity: (vdomDiscovery?.isDiscovering || !canDetectVdoms) ? 0.5 : 1,
                                    }}
                                >
                                    {vdomDiscovery?.isDiscovering ? t("Detecting…") : t("Show VDOMs")}
                                </button>
                                {vdomDiscovery?.vdoms !== null && vdomDiscovery?.vdoms !== undefined && !vdomDiscovery?.isDiscovering && (
                                    <span style={{
                                        padding: "3px 10px", borderRadius: "12px", fontSize: "12px", fontWeight: 600,
                                        background: vdomDiscovery.vdoms.length > 0 ? "#d1fae5" : "#f3f4f6",
                                        color: vdomDiscovery.vdoms.length > 0 ? "#065f46" : "#6b7280",
                                        border: `1px solid ${vdomDiscovery.vdoms.length > 0 ? "#6ee7b7" : "#d1d5db"}`,
                                    }}>
                                        {vdomDiscovery.vdoms.length > 0
                                            ? t("✓ VDOM Enabled ({{length}})", { length: vdomDiscovery.vdoms.length })
                                            : t("No VDOMs found")}
                                    </span>
                                )}
                            </div>
                            {vdomDiscovery?.error && (
                                <span style={{ fontSize: "12px", color: "#dc2626", display: "block", marginBottom: "4px" }}>
                                    {vdomDiscovery.error}
                                </span>
                            )}
                            {vdomDiscovery?.vdoms?.length > 0 ? (
                                <select name="vdom" value={value.vdom} onChange={onChange} style={inputStyle}>
                                    <option value="">{t("Select VDOM (default: root)")}</option>
                                    {vdomDiscovery.vdoms.map((v) => (
                                        <option key={v} value={v}>{v}</option>
                                    ))}
                                </select>
                            ) : (
                                <input type="text" name="vdom" value={value.vdom} onChange={onChange} placeholder={t("VDOM name (e.g. root)")} autoComplete="off" style={inputStyle} />
                            )}
                            <span style={hintStyle}>{t("Click \"Show VDOMs\" to list virtual domains, then pick the target VDOM.")}</span>
                        </div>
                    )}
                </div>
            )}

            {/* Linux / Apache / MongoDB: Sudo Password */}
            {needsSudo(deviceType) && (
                <div className="hardening-form-group">
                    <label>{t("Sudo Password")}</label>
                    <input type="password" name="sudo_password" value={value.sudo_password} onChange={onChange} placeholder={t("Sudo password (optional)")} autoComplete="off" style={inputStyle} />
                    <span style={hintStyle}>{t("Required for root access (defaults to SSH password)")}</span>
                </div>
            )}

            {/* MySQL: database login */}
            {isMySQL(deviceType) && (
                <>
                    <div className="hardening-form-group">
                        <label>{t("MySQL Username")}</label>
                        <input type="text" name="mysql_username" value={value.mysql_username} onChange={onChange} placeholder="root" autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{t("MySQL Password")} *</label>
                        <input type="password" name="mysql_password" value={value.mysql_password} onChange={onChange} placeholder={t("MySQL password")} autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{t("MySQL Port")}</label>
                        <input type="number" name="mysql_port" value={value.mysql_port} onChange={onChange} placeholder="3306" autoComplete="off" style={inputStyle} />
                    </div>
                </>
            )}

            {/* Oracle: database login */}
            {isOracle(deviceType) && (
                <>
                    <div className="hardening-form-group">
                        <label>{t("Oracle Username")}</label>
                        <input type="text" name="oracle_username" value={value.oracle_username} onChange={onChange} placeholder="system" autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{t("Oracle Password")} *</label>
                        <input type="password" name="oracle_password" value={value.oracle_password} onChange={onChange} placeholder={t("Oracle password")} autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{t("Service Name")}</label>
                        <input type="text" name="oracle_service" value={value.oracle_service} onChange={onChange} placeholder="ORCL" autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{t("Listener Port")}</label>
                        <input type="number" name="oracle_port" value={value.oracle_port} onChange={onChange} placeholder="1521" autoComplete="off" style={inputStyle} />
                    </div>
                </>
            )}

            {/* MariaDB: database login */}
            {isMariaDB(deviceType) && (
                <>
                    <div className="hardening-form-group">
                        <label>{t("MariaDB Username")}</label>
                        <input type="text" name="mariadb_username" value={value.mariadb_username} onChange={onChange} placeholder="root" autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{t("MariaDB Password")} *</label>
                        <input type="password" name="mariadb_password" value={value.mariadb_password} onChange={onChange} placeholder={t("MariaDB password")} autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{t("MariaDB Port")}</label>
                        <input type="number" name="mariadb_port" value={value.mariadb_port} onChange={onChange} placeholder="3306" autoComplete="off" style={inputStyle} />
                    </div>
                </>
            )}

            {/* PostgreSQL / Redis: database login */}
            {(isPostgres(deviceType) || isRedis(deviceType)) && (
                <>
                    <div className="hardening-form-group">
                        <label>{isPostgres(deviceType) ? t("PostgreSQL Role") : t("ACL User")}</label>
                        <input type="text" name={isPostgres(deviceType) ? "pg_username" : "redis_username"} value={isPostgres(deviceType) ? value.pg_username : value.redis_username} onChange={onChange} placeholder={isPostgres(deviceType) ? "postgres" : t("default user (optional)")} autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{isPostgres(deviceType) ? t("PostgreSQL Password") : t("Redis Password")}{isPostgres(deviceType) ? " *" : ""}</label>
                        <input type="password" name={isPostgres(deviceType) ? "pg_password" : "redis_password"} value={isPostgres(deviceType) ? value.pg_password : value.redis_password} onChange={onChange} placeholder={isPostgres(deviceType) ? t("PostgreSQL password") : t("Redis password (empty when none is set)")} autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{isPostgres(deviceType) ? t("PostgreSQL Port") : t("Redis Port")}</label>
                        <input type="number" name={isPostgres(deviceType) ? "pg_port" : "redis_port"} value={isPostgres(deviceType) ? value.pg_port : value.redis_port} onChange={onChange} placeholder={isPostgres(deviceType) ? "5432" : "6379"} autoComplete="off" style={inputStyle} />
                    </div>
                </>
            )}

            {/* MongoDB: extra DB credentials */}
            {isMongo(deviceType) && (
                <>
                    <div className="hardening-form-group">
                        <label>{t("MongoDB Username")}</label>
                        <input type="text" name="mongo_username" value={value.mongo_username} onChange={onChange} placeholder={t("admin (optional)")} autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{t("MongoDB Password")}</label>
                        <input type="password" name="mongo_password" value={value.mongo_password} onChange={onChange} placeholder={t("MongoDB password (optional)")} autoComplete="off" style={inputStyle} />
                    </div>
                    <div className="hardening-form-group">
                        <label>{t("MongoDB Port")}</label>
                        <input type="number" name="mongo_port" value={value.mongo_port} onChange={onChange} placeholder="27017" autoComplete="off" style={inputStyle} />
                    </div>
                </>
            )}
        </div>
    );
}
