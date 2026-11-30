/**
 * Redux slice: VMware connections, the sync, and the approval queue.
 */
import { createSlice, createAsyncThunk } from "@reduxjs/toolkit";
import api from "../config/api.js";
import { t } from "../i18n";
import { apiErrorDetail } from "../utils/apiError.js";

// =====================
// Connections
// =====================

export const fetchConnections = createAsyncThunk(
    "vmware/fetchConnections",
    async (_arg, { rejectWithValue }) => {
        try {
            return (await api.get("/api/vmware/connections")).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load the VMware connections")));
        }
    }
);

export const createConnection = createAsyncThunk(
    "vmware/createConnection",
    async (payload, { dispatch, rejectWithValue }) => {
        try {
            await api.post("/api/vmware/connections", payload);
            await dispatch(fetchConnections());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to save the connection")));
        }
    }
);

export const updateConnection = createAsyncThunk(
    "vmware/updateConnection",
    async ({ id, payload }, { dispatch, rejectWithValue }) => {
        try {
            await api.put(`/api/vmware/connections/${id}`, payload);
            await dispatch(fetchConnections());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to save the connection")));
        }
    }
);

export const deleteConnection = createAsyncThunk(
    "vmware/deleteConnection",
    async (id, { dispatch, rejectWithValue }) => {
        try {
            await api.delete(`/api/vmware/connections/${id}`);
            await dispatch(fetchConnections());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to delete the connection")));
        }
    }
);

export const testConnection = createAsyncThunk(
    "vmware/testConnection",
    async (id, { rejectWithValue }) => {
        try {
            return (await api.post(`/api/vmware/connections/${id}/test`)).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("The connection test failed")));
        }
    }
);

export const trustCertificate = createAsyncThunk(
    "vmware/trustCertificate",
    async (id, { dispatch, rejectWithValue }) => {
        try {
            await api.post(`/api/vmware/connections/${id}/trust-certificate`);
            await dispatch(fetchConnections());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Accepting the certificate failed")));
        }
    }
);

// A sync reads every virtual machine on the server; a thousand of them take
// minutes. The request waits for it (the server answers with the numbers, or
// with the reason the license stopped it), so the screen shows progress.
export const syncConnection = createAsyncThunk(
    "vmware/syncConnection",
    async (id, { dispatch, rejectWithValue }) => {
        try {
            const res = await api.post(`/api/vmware/connections/${id}/sync`);
            await dispatch(fetchConnections());
            await dispatch(fetchPending());
            return res.data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("The sync failed")));
        }
    }
);

// =====================
// The approval queue
// =====================

// `filters` is whatever the screen narrowed the queue to (cluster, folder,
// datacenter, power state, text). Whatever is empty is not sent, so the server's
// defaults apply and the URL stays readable.
export const fetchPending = createAsyncThunk(
    "vmware/fetchPending",
    async ({ status = "pending", filters = {} } = {}, { rejectWithValue }) => {
        const params = { status };
        for (const [key, value] of Object.entries(filters)) {
            if (value !== "" && value !== null && value !== undefined) params[key] = value;
        }
        try {
            return (await api.get("/api/vmware/pending", { params })).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load the approval queue")));
        }
    }
);

// What the filter dropdowns can offer, counted from the queue itself.
export const fetchFacets = createAsyncThunk(
    "vmware/fetchFacets",
    async (status = "pending", { rejectWithValue }) => {
        try {
            return (await api.get("/api/vmware/pending/facets", { params: { status } })).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load the queue filters")));
        }
    }
);

export const approveVm = createAsyncThunk(
    "vmware/approveVm",
    async ({ id, assetTypeId, hostAssetId }, { dispatch, rejectWithValue }) => {
        try {
            await api.post(`/api/vmware/pending/${id}/approve`, {
                asset_type_id: assetTypeId ?? null,
                host_asset_id: hostAssetId ?? null,
            });
            await dispatch(fetchPending());
            await dispatch(fetchConnections());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Approving the virtual machine failed")));
        }
    }
);

export const rejectVm = createAsyncThunk(
    "vmware/rejectVm",
    async ({ id, note }, { dispatch, rejectWithValue }) => {
        try {
            await api.post(`/api/vmware/pending/${id}/reject`, { note: note || null });
            await dispatch(fetchPending());
            await dispatch(fetchConnections());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Rejecting the virtual machine failed")));
        }
    }
);

export const bulkApproveVms = createAsyncThunk(
    "vmware/bulkApproveVms",
    async ({ ids, assetTypeId }, { dispatch, rejectWithValue }) => {
        try {
            const res = await api.post("/api/vmware/pending/bulk-approve", {
                ids,
                asset_type_id: assetTypeId ?? null,
            });
            await dispatch(fetchPending());
            await dispatch(fetchConnections());
            return res.data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Bulk approval failed")));
        }
    }
);

// =====================
// Slice
// =====================

const vmwareSlice = createSlice({
    name: "vmware",
    initialState: {
        connections: [],
        pending: [],
        pendingStatus: "pending",
        queueFilters: { cluster: "", datacenter: "", folder: "", power_state: "", q: "" },
        facets: { clusters: [], datacenters: [], folders: [], power_states: [] },
        isLoading: false,
        isSyncing: false,
        isSaving: false,
        error: null,
        successMessage: null,
        lastSync: null,
        lastTest: null,
    },
    reducers: {
        clearMessages: (state) => {
            state.error = null;
            state.successMessage = null;
            state.lastTest = null;
        },
        setPendingStatus: (state, action) => {
            state.pendingStatus = action.payload;
        },
        setQueueFilter: (state, action) => {
            const { name, value } = action.payload;
            state.queueFilters = { ...state.queueFilters, [name]: value };
        },
        clearQueueFilters: (state) => {
            state.queueFilters = { cluster: "", datacenter: "", folder: "", power_state: "", q: "" };
        },
    },
    extraReducers: (builder) => {
        builder
            .addCase(fetchConnections.pending, (state) => { state.isLoading = true; })
            .addCase(fetchConnections.fulfilled, (state, action) => {
                state.isLoading = false;
                state.connections = action.payload;
            })
            .addCase(fetchConnections.rejected, (state, action) => {
                state.isLoading = false;
                state.error = action.payload;
            })

            .addCase(createConnection.pending, (state) => { state.isSaving = true; state.error = null; })
            .addCase(createConnection.fulfilled, (state) => {
                state.isSaving = false;
                state.successMessage = t("Connection saved.");
            })
            .addCase(createConnection.rejected, (state, action) => {
                state.isSaving = false;
                state.error = action.payload;
            })

            .addCase(updateConnection.pending, (state) => { state.isSaving = true; state.error = null; })
            .addCase(updateConnection.fulfilled, (state) => {
                state.isSaving = false;
                state.successMessage = t("Connection saved.");
            })
            .addCase(updateConnection.rejected, (state, action) => {
                state.isSaving = false;
                state.error = action.payload;
            })

            .addCase(deleteConnection.fulfilled, (state) => {
                state.successMessage = t("Connection deleted. The assets it brought in are kept.");
            })
            .addCase(deleteConnection.rejected, (state, action) => { state.error = action.payload; })

            .addCase(testConnection.fulfilled, (state, action) => {
                state.lastTest = action.payload;
                state.error = action.payload?.ok ? null : action.payload?.reason;
                state.successMessage = action.payload?.ok
                    ? t("Connected to {{product}} {{version}}.", {
                        product: action.payload.product || t("the server"),
                        version: action.payload.version || "",
                    })
                    : null;
            })
            .addCase(testConnection.rejected, (state, action) => {
                state.lastTest = null;
                state.error = action.payload;
            })

            .addCase(trustCertificate.fulfilled, (state) => {
                state.successMessage = t("The new certificate is accepted.");
            })
            .addCase(trustCertificate.rejected, (state, action) => { state.error = action.payload; })

            .addCase(syncConnection.pending, (state) => { state.isSyncing = true; state.error = null; })
            .addCase(syncConnection.fulfilled, (state, action) => {
                state.isSyncing = false;
                state.lastSync = action.payload;
                state.successMessage = action.payload?.blocked
                    ? null
                    : t("Sync finished: {{found}} machine(s) read, {{matched}} already known, {{queued}} waiting for approval.",
                        {
                            found: action.payload.found ?? 0,
                            matched: action.payload.matched ?? 0,
                            queued: (action.payload.queued ?? 0) + (action.payload.added ?? 0),
                        });
                if (action.payload?.blocked) state.error = action.payload.reason;
            })
            .addCase(syncConnection.rejected, (state, action) => {
                state.isSyncing = false;
                state.error = action.payload;
            })

            .addCase(fetchPending.pending, (state) => { state.isLoading = true; })
            .addCase(fetchPending.fulfilled, (state, action) => {
                state.isLoading = false;
                state.pending = action.payload;
            })
            .addCase(fetchPending.rejected, (state, action) => {
                state.isLoading = false;
                state.error = action.payload;
            })

            .addCase(fetchFacets.fulfilled, (state, action) => {
                state.facets = action.payload;
            })

            .addCase(approveVm.fulfilled, (state) => {
                state.successMessage = t("The virtual machine is in the inventory.");
            })
            .addCase(approveVm.rejected, (state, action) => { state.error = action.payload; })

            .addCase(rejectVm.fulfilled, (state) => {
                state.successMessage = t("The virtual machine is rejected.");
            })
            .addCase(rejectVm.rejected, (state, action) => { state.error = action.payload; })

            .addCase(bulkApproveVms.fulfilled, (state, action) => {
                const approved = action.payload?.approved ?? 0;
                const failed = action.payload?.failed ?? [];
                state.successMessage = t("Approved {{count}}.", { count: approved });
                if (failed.length) {
                    state.error = t("{{count}} could not be added: {{first}}", {
                        count: failed.length,
                        first: failed[0].reason,
                    });
                }
            })
            .addCase(bulkApproveVms.rejected, (state, action) => { state.error = action.payload; });
    },
});

export const { clearMessages, setPendingStatus, setQueueFilter, clearQueueFilters } = vmwareSlice.actions;
export default vmwareSlice.reducer;
