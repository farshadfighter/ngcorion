/**
 * The Redux store with every slice.
 */
import { configureStore } from "@reduxjs/toolkit";
import authReducer from "./authSlice";
import userReducer from "./userSlice";
import assetReducer from "./assetSlice";
import requirementReducer from "./requirementSlice";
import discoveryReducer from "./discoverySlice";
import auditReducer from "./auditSlice";
import hardeningReducer from "./hardeningSlice";
import licenseReducer from "./licenseSlice";
import logsReducer from "./logsSlice.js";
import riskReducer from "./riskSlice.js";
import riskDetailReducer from "./riskDetailSlice.js";
import systemConfigReducer from "./systemConfigSlice.js";
import auditDashboardReducer from "./auditDashboardSlice.js";
import overviewDashboardReducer from "./overviewDashboardSlice.js";
import topologyReducer from "./topologySlice.jsx";
import architectureValidationReducer from "./architectureValidationSlice.jsx";
import designReducer from "./designSlice.jsx";
import schedulingReducer from "./schedulingSlice.jsx";
import cveReducer from "./cveSlice.jsx";
import nocReducer from "./nocSlice.jsx";
import vmwareReducer from "./vmwareSlice.jsx";
import agentReducer from "./agentSlice.jsx";
import ipamReducer from "./ipamSlice.jsx";


export const store = configureStore({
    reducer: {
        auth: authReducer,
        users: userReducer,
        assets: assetReducer,
        requirements: requirementReducer,
        discovery: discoveryReducer,
        audit: auditReducer,
        hardening: hardeningReducer,
        license: licenseReducer,
        logs: logsReducer,
        risk: riskReducer,
        riskDetail: riskDetailReducer,
        systemConfig: systemConfigReducer,
        auditDashboard: auditDashboardReducer,
        overviewDashboard: overviewDashboardReducer,
        topology: topologyReducer,
        architectureValidation: architectureValidationReducer,
        design: designReducer,
        scheduling: schedulingReducer,
        cve: cveReducer,
        noc: nocReducer,
        vmware: vmwareReducer,
        agent: agentReducer,
        ipam: ipamReducer,
    },
});