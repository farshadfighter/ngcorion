/**
 * Per device family: which credential fields the forms show, their labels and defaults,
 * validation, and how they are turned into the request body.
 */
import { DEFAULT_WINRM_PORT } from "./winrmDefaults";
import { t } from "../../i18n";
// Shared helpers for hardening credentials, used by HardenAllModal and
// FixSingleModal (and anywhere else that collects device credentials for a
// hardening run). Keeping the device-type predicates, the credential state
// shape, validation, and the request-payload builder in one place avoids the
// drift that previously let the two modals diverge (e.g. VDOM handling).

// Platforms that run on a Linux host and are audited as their own target over SSH.
export const LINUX_ROLES = ["docker", "kubernetes"];
export const isLinuxRole = (dt) => LINUX_ROLES.includes(dt);

// ─── Device type predicates ─────────────────────────────────────────────────
// Each accepts both forms a caller may hold: the bare DeviceType enum value
// stored on the session (audit.py::DeviceType -> "windows", "mssql", "linux")
// and the detailed sub_device_type ("windows-2022", "mssql-2019", "linux-ubuntu-22").
// isMssql/isWindows previously matched only the prefixed form, so a session
// carrying the bare "windows" fell through to the SSH branch below and asked a
// Windows Server for SSH credentials instead of WinRM. isLinux already had the
// two-form shape; these now match it.
export const isLinux    = (dt) => dt === "linux" || dt?.startsWith("linux-");
export const isCisco    = (dt) => dt === "cisco";
export const isNXOS     = (dt) => dt === "nxos";
export const isIOSXR    = (dt) => dt === "iosxr";
export const isFortinet = (dt) => dt === "fortinet";
export const isApache   = (dt) => dt === "apache";
export const isTomcat   = (dt) => dt === "tomcat";
export const isMongo    = (dt) => dt === "mongodb";
export const isMySQL    = (dt) => dt === "mysql";
export const isMariaDB  = (dt) => dt === "mariadb";
export const isOracle   = (dt) => dt === "oracle";
export const isPostgres = (dt) => dt === "postgresql";
export const isRedis    = (dt) => dt === "redis";
// ESXi: SSH as root or an Administrator-role account; the host has no sudo.
export const isESXi     = (dt) => dt === "esxi";
export const isNginx    = (dt) => dt === "nginx";
// Sophos Firewall: XML API over HTTPS with an API-enabled administrator.
export const isSophos   = (dt) => dt === "sophos";
export const isMssql    = (dt) => dt === "mssql" || dt?.startsWith("mssql-");
export const isWindows  = (dt) => dt === "windows" || dt?.startsWith("windows-");
export const needsSecret = (dt) => isCisco(dt) || isNXOS(dt) || isIOSXR(dt);
export const needsSudo  = (dt) => isLinux(dt) || isApache(dt) || isTomcat(dt) || isMongo(dt) || isMySQL(dt) || isMariaDB(dt) || isOracle(dt) || isPostgres(dt) || isRedis(dt) || isNginx(dt) || isLinuxRole(dt);

// Windows Server roles audited as their own target (app/core/target_catalog.py).
// They connect the way Windows Server does: WinRM with a Windows account.
export const WINDOWS_ROLES = ["active_directory", "dns_server", "dhcp_server", "iis", "exchange", "sharepoint"];
// Names and benchmarks of the benchmark-engine targets (Windows roles and Linux platforms).
export const ROLE_NAMES = { vcenter: "VMware vCenter", exchange: "Microsoft Exchange Server", sharepoint: "Microsoft SharePoint Server", nxos: "Cisco NX-OS", iosxr: "Cisco IOS XR", junos: "Juniper Junos", panos: "Palo Alto PAN-OS", bigip: "F5 BIG-IP", gaia: "Check Point Gaia", huawei: "Huawei VRP", h3c: "H3C Comware", mikrotik: "MikroTik RouterOS", active_directory: "Active Directory", dns_server: "Windows DNS Server", dhcp_server: "Windows DHCP Server", iis: "IIS 10", docker: "Docker", kubernetes: "Kubernetes", mysql: "MySQL 8", mariadb: "MariaDB", oracle: "Oracle Database", postgresql: "PostgreSQL", redis: "Redis", esxi: "VMware ESXi", nginx: "NGINX", sophos: "Sophos Firewall" };
// What each target is audited against (shown as "Benchmark" on result pages).
export const roleBenchmark = (dt) => ({
    exchange: t("CIS Microsoft Exchange Server"),
    sharepoint: t("CIS Microsoft SharePoint Server 2016/2019"),
    vcenter: t("CIS VMware vCenter"),
    nxos: t("CIS Cisco NX-OS"),
    iosxr: t("CIS Cisco IOS XR"),
    junos: t("CIS Juniper Junos"),
    panos: t("CIS Palo Alto Networks PAN-OS"),
    bigip: t("CIS F5 BIG-IP"),
    gaia: t("CIS Check Point Firewall"),
    huawei: t("CIS Huawei VRP"),
    h3c: t("CIS H3C Comware"),
    mikrotik: t("CIS MikroTik RouterOS"),
    active_directory: t("CIS domain controller + domain checks"),
    dns_server: t("DISA STIG - Windows DNS Server"),
    dhcp_server: t("Microsoft guidance - Windows DHCP Server"),
    iis: t("CIS Microsoft IIS 7/8/10"),
    docker: t("CIS Docker Benchmark 1.6.0-1.9.0"),
    kubernetes: t("CIS Kubernetes Benchmark"),
    mysql: t("CIS Oracle MySQL Enterprise Edition 5.6-9.7"),
    mariadb: t("CIS MariaDB"),
    oracle: t("CIS Oracle Database 12c-26ai"),
    postgresql: t("CIS PostgreSQL"),
    redis: t("CIS Redis"),
    esxi: t("CIS VMware ESXi 6.7-9.0"),
    nginx: t("CIS NGINX Benchmark v3.1.0"),
    sophos: t("Sophos Firewall hardening guidance"),
})[dt];
export const isWindowsRole = (dt) => WINDOWS_ROLES.includes(dt);
export const usesWinRM     = (dt) => isWindows(dt) || isWindowsRole(dt);

// ─── Default form state ──────────────────────────────────────────────────────
export const defaultCredentialsState = {
    // SSH-based (Linux, Cisco, Fortinet, Apache, MongoDB)
    ssh_username:     "",
    ssh_password:     "",
    ssh_port:         "22",
    ssh_secret:       "",       // Cisco only
    vdom:             "",       // Fortinet only
    sudo_password:    "",       // Linux / Apache / MongoDB / Docker / Kubernetes
    // MongoDB extra
    mongo_username:   "",
    mongo_password:   "",
    mongo_port:       "27017",
    mysql_username:   "root",
    mysql_password:   "",
    mysql_port:       "3306",
    mariadb_username: "root",
    mariadb_password: "",
    mariadb_port:     "3306",
    oracle_username:  "",
    oracle_password:  "",
    oracle_service:   "ORCL",
    oracle_port:      "1521",
    // PostgreSQL / Redis
    pg_username:      "postgres",
    pg_password:      "",
    pg_port:          "5432",
    redis_username:   "",
    redis_password:   "",
    redis_port:       "6379",
    // MSSQL
    mssql_username:   "",
    mssql_password:   "",
    mssql_port:       "1433",
    // Sophos Firewall XML API
    sophos_username:  "",
    sophos_password:  "",
    sophos_port:      "4444",
    // Windows (WinRM)
    windows_username: "",
    windows_password: "",
    winrm_port:       DEFAULT_WINRM_PORT,
    transport:        "ntlm",
};

// ─── Validation ──────────────────────────────────────────────────────────────
// Returns a { fieldName: message } object. Empty object means valid.
export function validateCredentials(deviceType, creds) {
    const errors = {};
    if (usesWinRM(deviceType)) {
        if (!creds.windows_username?.trim()) errors.windows_username = t("Windows Username is required");
        if (!creds.windows_password?.trim()) errors.windows_password = t("Windows Password is required");
    } else if (isSophos(deviceType)) {
        if (!creds.sophos_username?.trim()) errors.sophos_username = t("API Username is required");
        if (!creds.sophos_password?.trim()) errors.sophos_password = t("API Password is required");
    } else if (isMssql(deviceType)) {
        if (!creds.mssql_username?.trim()) errors.mssql_username = "SQL Server Username is required";
        if (!creds.mssql_password?.trim()) errors.mssql_password = "SQL Server Password is required";
    } else {
        if (!creds.ssh_username?.trim()) errors.ssh_username = "SSH Username is required";
        if (!creds.ssh_password?.trim()) errors.ssh_password = "SSH Password is required";
        if (isMySQL(deviceType) && !creds.mysql_password?.trim()) errors.mysql_password = t("MySQL Password is required");
        if (isMariaDB(deviceType) && !creds.mariadb_password?.trim()) errors.mariadb_password = t("MariaDB Password is required");
        if (isOracle(deviceType) && !creds.oracle_password?.trim()) errors.oracle_password = t("Oracle Password is required");
        if (isPostgres(deviceType) && !creds.pg_password?.trim()) errors.pg_password = t("PostgreSQL Password is required");
    }
    return errors;
}

// ─── Request payload builder ─────────────────────────────────────────────────
// Builds the credentials object sent to the hardening execute endpoints.
export function buildCredentials(deviceType, creds, { vdomEnabled = false } = {}) {
    if (usesWinRM(deviceType)) {
        return {
            windows_username: creds.windows_username,
            windows_password: creds.windows_password,
            winrm_port:       parseInt(creds.winrm_port) || Number(DEFAULT_WINRM_PORT),
            transport:        creds.transport || "ntlm",
        };
    }
    if (isSophos(deviceType)) {
        return {
            sophos_username: creds.sophos_username,
            sophos_password: creds.sophos_password,
            sophos_port:     parseInt(creds.sophos_port) || 4444,
        };
    }
    if (isMssql(deviceType)) {
        return {
            mssql_username: creds.mssql_username,
            mssql_password: creds.mssql_password,
            mssql_port:     parseInt(creds.mssql_port) || 1433,
        };
    }
    return {
        ssh_username: creds.ssh_username,
        ssh_password: creds.ssh_password,
        ssh_port:     parseInt(creds.ssh_port) || 22,
        ...(needsSecret(deviceType) && creds.ssh_secret   && { ssh_secret:     creds.ssh_secret }),
        ...(isFortinet(deviceType) && vdomEnabled && creds.vdom && { vdom:      creds.vdom }),
        ...(needsSudo(deviceType)  && creds.sudo_password && { sudo_password:  creds.sudo_password }),
        ...(isMongo(deviceType)    && creds.mongo_username && { mongo_username: creds.mongo_username }),
        ...(isMongo(deviceType)    && creds.mongo_password && { mongo_password: creds.mongo_password }),
        ...(isMongo(deviceType)    && { mongo_port: parseInt(creds.mongo_port) || 27017 }),
        ...(isMySQL(deviceType)    && { mysql_username: creds.mysql_username || "root",
                                        mysql_password: creds.mysql_password,
                                        mysql_port: parseInt(creds.mysql_port) || 3306 }),
        ...(isMariaDB(deviceType)  && { mariadb_username: creds.mariadb_username || "root",
                                        mariadb_password: creds.mariadb_password,
                                        mariadb_port: parseInt(creds.mariadb_port) || 3306 }),
        ...(isOracle(deviceType)   && { oracle_username: creds.oracle_username,
                                        oracle_password: creds.oracle_password,
                                        oracle_service: creds.oracle_service || "ORCL",
                                        oracle_port: parseInt(creds.oracle_port) || 1521 }),
        ...(isPostgres(deviceType) && { pg_username: creds.pg_username || "postgres",
                                        pg_password: creds.pg_password,
                                        pg_port: parseInt(creds.pg_port) || 5432 }),
        ...(isRedis(deviceType)    && { redis_port: parseInt(creds.redis_port) || 6379,
                                        ...(creds.redis_username && { redis_username: creds.redis_username }),
                                        ...(creds.redis_password && { redis_password: creds.redis_password }) }),
    };
}
