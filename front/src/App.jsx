/**
 * Application routes. Public pages (login, password reset, license activation) first; everything
 * else sits inside DashboardLayout behind ProtectedRoute, and each page is wrapped in
 * RequirePermission with the backend module it reads, so a user without access sees "Access
 * denied" instead of a broken page. Pages are lazy-loaded from components/routePages.jsx.
 */
import { lazy, useEffect, useState } from "react";
import "./assets/Login.css";
import "./assets/Dashboard.css";
import "./assets/UserManagement.css";
import "./assets/AssetList.css";
import "./assets/AssetRequirement.css";
import { BrowserRouter, Route, Routes, Navigate } from "react-router-dom";
import { Login } from "./components/Login.jsx";
import { ForgotPassword } from "./components/ForgotPassword.jsx";
import { ResetPassword } from "./components/ResetPassword.jsx";
import { DashboardLayout } from "./components/DashboardLayout.jsx";
import { ProtectedRoute } from "./components/ProtectedRoute.jsx";
import { LicenseActivationScreen } from "./components/License/LicenseActivationScreen.jsx";
import AssetLimitModal from './components/License/AssetLimitModal';
import {PermissionToast} from "./components/UserManagement/Permissiontoast.jsx";
import { MaintenanceOverlay } from "./components/SystemBackup/MaintenanceOverlay.jsx";

// Pages load on first visit (code splitting); the shell above loads at once.
const AssetRequirement = lazy(() => import("./components/AssetRequirement/AssetRequirement").then((m) => ({ default: m.AssetRequirement })));
const AssetManagementDashboard = lazy(() => import("./components/AssetManagement/AssetManagementDashboard").then((m) => ({ default: m.AssetManagementDashboard })));
const AuditingDashboard = lazy(() => import("./components/Auditing/AuditingDashboard").then((m) => ({ default: m.AuditingDashboard })));
const AuditingList = lazy(() => import("./components/Auditing/AuditingList").then((m) => ({ default: m.AuditingList })));
const ApiKeysPage = lazy(() => import("./components/UserManagement/ApiKeysPage").then((m) => ({ default: m.ApiKeysPage })));
const UserManagement = lazy(() => import("./components/UserManagement/UserManagement").then((m) => ({ default: m.UserManagement })));
const AuditTrailPage = lazy(() => import("./components/Logs/AuditTrailPage").then((m) => ({ default: m.AuditTrailPage })));
const BackupPage = lazy(() => import("./components/Backup/BackupPage"));
const BackupOverview = lazy(() => import("./components/Backup/BackupOverview").then((m) => ({ default: m.BackupOverview })));
const RestoreHistory = lazy(() => import("./components/Backup/RestoreHistory").then((m) => ({ default: m.RestoreHistory })));
const License = lazy(() => import("./components/License/License").then((m) => ({ default: m.License })));
const RiskAsset = lazy(() => import("./components/Risk/RiskAsset").then((m) => ({ default: m.RiskAsset })));
const RiskIntelDashboard = lazy(() => import("./components/Risk/RiskIntelDashboard").then((m) => ({ default: m.RiskIntelDashboard })));
const AssetRiskDetail = lazy(() => import("./components/Risk/detail/AssetRiskDetail").then((m) => ({ default: m.AssetRiskDetail })));
const HardeningDashboard = lazy(() => import("./components/Hardening/dashboard/HardeningDashboard").then((m) => ({ default: m.HardeningDashboard })));
const OverviewDashboard = lazy(() => import("./components/Overview/OverviewDashboard").then((m) => ({ default: m.OverviewDashboard })));
const SystemConfiguration = lazy(() => import("./components/SystemConfig/SystemConfiguration").then((m) => ({ default: m.SystemConfiguration })));
const TopologyDashboard = lazy(() => import("./components/Topology/TopologyDashboard").then((m) => ({ default: m.TopologyDashboard })));
const ArchitectureValidationDashboard = lazy(() => import("./components/ArchitectureValidation/ArchitectureValidationDashboard").then((m) => ({ default: m.ArchitectureValidationDashboard })));
const DesignList = lazy(() => import("./components/DesignConfiguration/DesignList").then((m) => ({ default: m.DesignList })));
const SuggestedDesign = lazy(() => import("./components/DesignConfiguration/SuggestedDesign").then((m) => ({ default: m.SuggestedDesign })));
const DesignDetail = lazy(() => import("./components/DesignConfiguration/DesignDetail").then((m) => ({ default: m.DesignDetail })));
const DesignCanvas = lazy(() => import("./components/DesignConfiguration/DesignCanvas").then((m) => ({ default: m.DesignCanvas })));
const ScheduledJobsPage = lazy(() => import("./components/Scheduling/ScheduledJobsPage").then((m) => ({ default: m.ScheduledJobsPage })));
const CveFindings = lazy(() => import("./components/CVE/CveFindings").then((m) => ({ default: m.CveFindings })));
const CertificatesPage = lazy(() => import("./components/CVE/CertificatesPage").then((m) => ({ default: m.CertificatesPage })));
const CveDatabase = lazy(() => import("./components/CVE/CveDatabase").then((m) => ({ default: m.CveDatabase })));
const NocDashboard = lazy(() => import("./components/NOC/NocDashboard").then((m) => ({ default: m.NocDashboard })));
const VmwarePage = lazy(() => import("./components/VMware/VmwarePage").then((m) => ({ default: m.VmwarePage })));
const AgentPage = lazy(() => import("./components/Agent/AgentPage").then((m) => ({ default: m.AgentPage })));
const IpamPage = lazy(() => import("./components/Ipam/IpamPage").then((m) => ({ default: m.IpamPage })));
const AssetDetailPage = lazy(() => import("./components/AssetList/AssetDetailPage").then((m) => ({ default: m.AssetDetailPage })));
const SyslogPage = lazy(() => import("./components/NOC/SyslogPage").then((m) => ({ default: m.SyslogPage })));
const UnknownDevicesPage = lazy(() => import("./components/NOC/UnknownDevicesPage").then((m) => ({ default: m.UnknownDevicesPage })));
const NocHostList = lazy(() => import("./components/NOC/NocHostList").then((m) => ({ default: m.NocHostList })));
const AlertsPage = lazy(() => import("./components/Alerts/AlertsPage").then((m) => ({ default: m.AlertsPage })));
const NotificationsPage = lazy(() => import("./components/Notifications/NotificationsPage").then((m) => ({ default: m.NotificationsPage })));
const RemediationPage = lazy(() => import("./components/Remediation/RemediationPage").then((m) => ({ default: m.RemediationPage })));
const AcceptancesPage = lazy(() => import("./components/Remediation/AcceptancesPage").then((m) => ({ default: m.AcceptancesPage })));
const BenchmarkPolicyPage = lazy(() => import("./components/Remediation/BenchmarkPolicyPage").then((m) => ({ default: m.BenchmarkPolicyPage })));
const CustomBenchmarksPage = lazy(() => import("./components/Auditing/CustomBenchmarksPage").then((m) => ({ default: m.CustomBenchmarksPage })));
const ComplianceStandardsPage = lazy(() => import("./components/Remediation/ComplianceStandardsPage").then((m) => ({ default: m.ComplianceStandardsPage })));
const ReportsCatalog = lazy(() => import("./components/Reports/ReportsCatalog").then((m) => ({ default: m.ReportsCatalog })));
const ReportBuilder = lazy(() => import("./components/Reports/ReportBuilder").then((m) => ({ default: m.ReportBuilder })));
const ReportsArchive = lazy(() => import("./components/Reports/ReportsArchive").then((m) => ({ default: m.ReportsArchive })));
const ReportSchedules = lazy(() => import("./components/Reports/ReportSchedules").then((m) => ({ default: m.ReportSchedules })));
const AssetGroupsPage = lazy(() => import("./components/AssetGroups/AssetGroupsPage").then((m) => ({ default: m.AssetGroupsPage })));
const BackupSchedulesPage = lazy(() => import("./components/Backup/BackupSchedulesPage").then((m) => ({ default: m.BackupSchedulesPage })));
const GroupRunsPage = lazy(() => import("./components/AssetGroups/GroupRunsPage").then((m) => ({ default: m.GroupRunsPage })));
const SoftwarePage = lazy(() => import("./components/Software/SoftwarePage").then((m) => ({ default: m.SoftwarePage })));
const LifecyclePage = lazy(() => import("./components/Software/LifecyclePage").then((m) => ({ default: m.LifecyclePage })));
const SystemBackup = lazy(() => import("./components/SystemBackup/SystemBackup").then((m) => ({ default: m.SystemBackup })));
const SoftwareUpdate = lazy(() => import("./components/SoftwareUpdate/SoftwareUpdate").then((m) => ({ default: m.SoftwareUpdate })));
const NocHostDetail = lazy(() => import("./components/NOC/NocHostDetail").then((m) => ({ default: m.NocHostDetail })));
import {
    RequireAdmin,
    RequireAnyPermission,
    RequirePermission,
    ByQuery,
    AssetListRoute,
    AutoDiscoveryRoute,
    HardeningRoute,
} from "./components/routePages.jsx";
import { Provider, useDispatch, useSelector } from "react-redux";
import { store } from "./store/index";
import { getLicenseStatusThunk } from "./store/licenseSlice";
import { verifyToken } from "./store/authSlice";
import { t } from "./i18n";

function AppContent() {
    const dispatch = useDispatch();
    const { isValid } = useSelector((state) => state.license);
    const { authChecked } = useSelector((state) => state.auth);
    const [licenseChecked, setLicenseChecked] = useState(false);

    // چک کردن وضعیت لایسنس در startup
    useEffect(() => {
        dispatch(getLicenseStatusThunk()).finally(() => {
            setLicenseChecked(true);
        });
    }, [dispatch]);

    // Validate the stored token against the backend BEFORE rendering any
    // protected route. verifyToken resolves authChecked either way (valid →
    // stay logged in; missing/expired → session cleared, route to login), so no
    // protected content renders until the session is confirmed. Fixes the
    // "dashboard flash then kicked to login" on load.
    useEffect(() => {
        dispatch(verifyToken());
    }, [dispatch]);

    // نمایش loading تا زمانی که لایسنس چک شود و توکن اعتبارسنجی شود
    if (!licenseChecked || !authChecked) {
        return (
            <div
                style={{
                    minHeight: "100vh",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    backgroundColor: "#F9FAFB",
                }}
            >
                <div style={{ textAlign: "center" }}>
                    <div
                        style={{
                            width: "48px",
                            height: "48px",
                            border: "4px solid #E5E7EB",
                            borderTopColor: "#111827",
                            borderRadius: "50%",
                            animation: "spin 0.8s linear infinite",
                            margin: "0 auto 16px",
                        }}
                    />
                    <div style={{ fontSize: "14px", color: "#6B7280" }}>
                        {t("Checking license...")}
                    </div>
                </div>
                <style>{`
                    @keyframes spin {
                        to { transform: rotate(360deg); }
                    }
                `}</style>
            </div>
        );
    }

    // اگر لایسنس معتبر نیست، صفحه فعال‌سازی را نمایش بده
    if (!isValid) {
        return <LicenseActivationScreen />;
    }

    // اگر لایسنس معتبر است، برنامه را نمایش بده
    return (
        <>
            <BrowserRouter>
                <Routes>
                    {/* صفحه لاگین */}
                    <Route path="/" element={<Login />} />

                    {/* بازیابی رمز عبور */}
                    <Route path="/forgot-password" element={<ForgotPassword />} />
                    <Route path="/reset-password" element={<ResetPassword />} />

                    {/* ── Protected app: shared layout (sidebar + header) with a
                           child route per section, so every section has its own
                           deep-linkable URL. ── */}
                    <Route
                        element={
                            <ProtectedRoute>
                                <DashboardLayout />
                            </ProtectedRoute>
                        }
                    >
                        <Route path="/overview" element={<OverviewDashboard />} />

                        {/* Asset Management */}
                        <Route path="/assets" element={
                            <RequireAnyPermission modules={["asset_list", "asset_requirement", "asset_auto_discovery"]}
                                                  name={t("Asset Management")}>
                                <AssetManagementDashboard />
                            </RequireAnyPermission>
                        } />
                        <Route path="/assets/requirements" element={
                            <RequirePermission module="asset_requirement" name={t("Asset Requirement")}>
                                <AssetRequirement />
                            </RequirePermission>
                        } />
                        <Route path="/assets/inventory" element={
                            <RequirePermission module="asset_list" name={t("Asset List")}>
                                <AssetListRoute />
                            </RequirePermission>
                        } />
                        <Route path="/assets/inventory/:assetId" element={
                            <RequirePermission module="asset_list" name={t("Asset List")}>
                                <AssetDetailPage />
                            </RequirePermission>
                        } />
                        <Route path="/assets/groups" element={
                            <RequirePermission module="asset_list" name={t("Asset groups")}>
                                <ByQuery><AssetGroupsPage /></ByQuery>
                            </RequirePermission>
                        } />
                        <Route path="/assets/software" element={
                            <RequirePermission module="asset_list" name={t("Software")}>
                                <ByQuery><SoftwarePage /></ByQuery>
                            </RequirePermission>
                        } />
                        <Route path="/assets/software/lifecycle" element={
                            <RequirePermission module="asset_list" name={t("End of life")}>
                                <LifecyclePage />
                            </RequirePermission>
                        } />
                        <Route path="/assets/discovery" element={
                            <RequirePermission module="asset_auto_discovery" name={t("Auto Discovery")}>
                                <AutoDiscoveryRoute />
                            </RequirePermission>
                        } />

                        {/* Schedule Discovery - lives under Asset Management, not a
                            standalone section (product decision: this is a scheduled
                            variant of Auto Discovery, not a separate feature) */}
                        <Route path="/assets/schedule-discovery" element={
                            <RequirePermission module="asset_auto_discovery" name={t("Schedule Discovery")}>
                                <ScheduledJobsPage key="discovery" jobType="discovery" />
                            </RequirePermission>
                        } />

                        {/* Auditing */}
                        <Route path="/audit" element={
                            <RequirePermission module="auditing" name={t("Auditing")}>
                                <AuditingDashboard />
                            </RequirePermission>
                        } />
                        <Route path="/audit/sessions" element={
                            <RequirePermission module="auditing" name={t("Auditing")}>
                                <AuditingList />
                            </RequirePermission>
                        } />
                        <Route path="/audit/schedule-auditing" element={
                            <RequirePermission module="auditing" name={t("Schedule Auditing")}>
                                <ScheduledJobsPage key="audit" jobType="audit" />
                            </RequirePermission>
                        } />
                        <Route path="/audit/group-runs" element={
                            <RequirePermission module="auditing" name={t("Group audits")}>
                                <GroupRunsPage />
                            </RequirePermission>
                        } />
                        <Route path="/audit/group-runs/:runId" element={
                            <RequirePermission module="auditing" name={t("Group audits")}>
                                <GroupRunsPage />
                            </RequirePermission>
                        } />
                        <Route path="/audit/sessions/:sessionId" element={
                            <RequirePermission module="auditing" name={t("Auditing")}>
                                <AuditingList />
                            </RequirePermission>
                        } />

                        {/* Hardening */}
                        <Route path="/hardening" element={
                            <RequirePermission module="hardening" name={t("Hardening")}>
                                <HardeningRoute />
                            </RequirePermission>
                        } />
                        <Route path="/hardening/overview" element={
                            <RequirePermission module="hardening" name={t("Hardening")}>
                                <HardeningDashboard />
                            </RequirePermission>
                        } />

                        {/* Backup & Restore */}
                        <Route path="/backup/overview" element={
                            <RequirePermission module="backup" name={t("Backup & Restore")}>
                                <BackupOverview />
                            </RequirePermission>
                        } />
                        <Route path="/backup" element={
                            <RequirePermission module="backup" name={t("Backup & Restore")}>
                                <BackupPage />
                            </RequirePermission>
                        } />
                        <Route path="/backup/schedules" element={
                            <RequirePermission module="backup" name={t("Backup schedules")}>
                                <BackupSchedulesPage />
                            </RequirePermission>
                        } />
                        <Route path="/backup/runs" element={
                            <RequirePermission module="backup" name={t("Backup runs")}>
                                <GroupRunsPage key="backup-runs" kind="backup" />
                            </RequirePermission>
                        } />
                        <Route path="/backup/runs/:runId" element={
                            <RequirePermission module="backup" name={t("Backup runs")}>
                                <GroupRunsPage key="backup-run" kind="backup" />
                            </RequirePermission>
                        } />
                        <Route path="/backup/restores" element={
                            <RequirePermission module="backup" name={t("Backup & Restore")}>
                                <RestoreHistory />
                            </RequirePermission>
                        } />

                        {/* Network Design */}
                        <Route path="/topology" element={
                            <RequirePermission module="topology" name={t("Topology")}>
                                <TopologyDashboard />
                            </RequirePermission>
                        } />
                        <Route path="/design-suggestion" element={
                            <RequirePermission module="design_configuration" name={t("Suggested Design")}>
                                <SuggestedDesign />
                            </RequirePermission>
                        } />
                        <Route path="/architecture-validation" element={
                            <RequirePermission module="architecture_validation" name={t("Architecture Validation")}>
                                <ArchitectureValidationDashboard />
                            </RequirePermission>
                        } />
                        <Route path="/design-configuration" element={
                            <RequirePermission module="design_configuration" name={t("Design & Configuration")}>
                                <DesignList />
                            </RequirePermission>
                        } />
                        <Route path="/design-configuration/designs/:designId" element={
                            <RequirePermission module="design_configuration" name={t("Design & Configuration")}>
                                <DesignDetail />
                            </RequirePermission>
                        } />
                        <Route path="/design-configuration/versions/:versionId" element={
                            <RequirePermission module="design_configuration" name={t("Design & Configuration")}>
                                <DesignCanvas />
                            </RequirePermission>
                        } />

                        {/* Vulnerability Management */}
                        <Route path="/cve" element={
                            <RequirePermission module="cve" name={t("CVE")}>
                                <CveFindings />
                            </RequirePermission>
                        } />
                        <Route path="/cve/certificates" element={
                            <RequirePermission module="cve" name={t("TLS certificates")}>
                                <CertificatesPage />
                            </RequirePermission>
                        } />
                        <Route path="/cve/database" element={
                            <RequirePermission module="cve" name={t("CVE")}>
                                <CveDatabase />
                            </RequirePermission>
                        } />

                        {/* NOC */}
                        <Route path="/noc/dashboard" element={
                            <RequirePermission module="noc" name={t("NOC Dashboard")}>
                                <NocDashboard />
                            </RequirePermission>
                        } />
                        <Route path="/noc/hosts" element={
                            <RequirePermission module="noc" name={t("NOC Host")}>
                                <NocHostList />
                            </RequirePermission>
                        } />
                        <Route path="/noc/hosts/:assetId" element={
                            <RequirePermission module="noc" name={t("NOC Host")}>
                                <NocHostDetail />
                            </RequirePermission>
                        } />
                        <Route path="/noc/syslog" element={
                            <RequirePermission module="noc" name={t("Syslog")}>
                                <SyslogPage />
                            </RequirePermission>
                        } />
                        <Route path="/noc/unknown-devices" element={
                            <RequirePermission module="noc" name={t("Unknown devices")}>
                                <UnknownDevicesPage />
                            </RequirePermission>
                        } />

                        {/* VMware inventory sync */}
                        <Route path="/vmware" element={
                            <RequirePermission module="vmware" name={t("VMware Sync")}>
                                <VmwarePage />
                            </RequirePermission>
                        } />

                        {/* Inventory agent */}
                        <Route path="/agent" element={
                            <RequirePermission module="agent" name={t("Agent")}>
                                <AgentPage />
                            </RequirePermission>
                        } />

                        {/* The address register */}
                        <Route path="/ipam" element={
                            <RequirePermission module="ipam" name={t("IP address register")}>
                                <IpamPage />
                            </RequirePermission>
                        } />

                        {/* System Settings */}
                        <Route path="/settings/users" element={
                            <RequirePermission module="user_management" name={t("User Management")}>
                                <UserManagement />
                            </RequirePermission>
                        } />
                        <Route path="/settings/logs" element={
                            <RequirePermission module="logs" name={t("System Logs")}>
                                <AuditTrailPage initialTab="modules" />
                            </RequirePermission>
                        } />
                        <Route path="/settings/audit-trail" element={
                            <RequirePermission module="logs" name={t("Audit trail")}>
                                <AuditTrailPage />
                            </RequirePermission>
                        } />
                        <Route path="/alerts" element={<AlertsPage />} />
                        <Route path="/remediation" element={
                            <RequirePermission module="remediation" name={t("Remediation")}>
                                <RemediationPage />
                            </RequirePermission>
                        } />
                        <Route path="/remediation/policy" element={
                            <RequirePermission module="auditing" name={t("Benchmark policy")}>
                                <BenchmarkPolicyPage />
                            </RequirePermission>
                        } />
                        <Route path="/remediation/custom-benchmarks" element={
                            <RequirePermission module="auditing" name={t("Organisation benchmarks")}>
                                <CustomBenchmarksPage />
                            </RequirePermission>
                        } />
                        <Route path="/compliance" element={
                            <RequirePermission module="auditing" name={t("Compliance with standards")}>
                                <ComplianceStandardsPage />
                            </RequirePermission>
                        } />
                        <Route path="/remediation/acceptances" element={
                            <RequirePermission module="remediation" name={t("Accepted Risks")}>
                                <AcceptancesPage />
                            </RequirePermission>
                        } />
                        <Route path="/reports" element={
                            <RequirePermission module="reports" name={t("Reports")}>
                                <ReportsCatalog />
                            </RequirePermission>
                        } />
                        <Route path="/reports/new/:template" element={
                            <RequirePermission module="reports" name={t("Reports")}>
                                <ReportBuilder />
                            </RequirePermission>
                        } />
                        <Route path="/reports/archive" element={
                            <RequirePermission module="reports" name={t("Report archive")}>
                                <ByQuery><ReportsArchive /></ByQuery>
                            </RequirePermission>
                        } />
                        <Route path="/reports/schedules" element={
                            <RequirePermission module="reports" name={t("Report schedules")}>
                                <ReportSchedules />
                            </RequirePermission>
                        } />
                        <Route path="/settings/notifications" element={
                            <RequirePermission module="system_config" name={t("Notifications")}>
                                <NotificationsPage />
                            </RequirePermission>
                        } />
                        <Route path="/settings/system-backup" element={
                            <RequireAdmin name={t("NGCorion backup")}>
                                <SystemBackup />
                            </RequireAdmin>
                        } />
                        <Route path="/settings/software-update" element={
                            <RequireAdmin name={t("Software update")}>
                                <SoftwareUpdate />
                            </RequireAdmin>
                        } />
                        <Route path="/settings/license" element={
                            <RequireAdmin name={t("License Management")}><License /></RequireAdmin>
                        } />
                        <Route path="/settings/api-keys" element={
                            <RequireAdmin name={t("API keys")}><ApiKeysPage /></RequireAdmin>
                        } />
                        <Route path="/settings/system" element={
                            <RequirePermission module="system_config" name={t("System Configuration")}>
                                <SystemConfiguration />
                            </RequirePermission>
                        } />
                        {/* Both former pages now live as dialogs inside System Configuration. */}
                        <Route path="/settings/ntp" element={<Navigate to="/settings/system" replace />} />
                        <Route path="/settings/snmp" element={<Navigate to="/settings/system" replace />} />

                        {/* Risk Intelligence */}
                        <Route path="/risk/assets" element={
                            <RequirePermission module="risk" name={t("Risk Asset")}>
                                <RiskAsset />
                            </RequirePermission>
                        } />
                        <Route path="/risk/assets/:assetId" element={
                            <RequirePermission module="risk" name={t("Risk Asset")}>
                                <AssetRiskDetail />
                            </RequirePermission>
                        } />
                        {/* KPI + charts overview. Not in the sidebar yet — its
                            placement in the menu is still pending in Figma. */}
                        <Route path="/risk/overview" element={
                            <RequirePermission module="risk" name={t("Risk Intelligence")}>
                                <RiskIntelDashboard />
                            </RequirePermission>
                        } />
                        {/* Legacy path kept as an alias of the Risk Asset page */}
                        <Route path="/risk/exposure" element={<Navigate to="/risk/assets" replace />} />
                    </Route>

                    {/* Legacy /dashboard → overview, plus catch-all */}
                    <Route path="/dashboard" element={<Navigate to="/overview" replace />} />
                    <Route path="*" element={<Navigate to="/overview" replace />} />
                </Routes>
                {/* The license's asset limit refused something (any page); inside the router for its link. */}
                <AssetLimitModal />
            </BrowserRouter>

            <PermissionToast />
            <MaintenanceOverlay />
        </>
    );
}

function App() {
    return (
        <Provider store={store}>
            <AppContent />
        </Provider>
    );
}

export default App;
