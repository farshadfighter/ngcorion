/**
 * Redux slice: NOC hosts, credentials, polling and metrics.
 */
import { createSlice, createAsyncThunk } from "@reduxjs/toolkit";
import api from "../config/api.js";
import { t } from "../i18n";
import { apiErrorDetail } from "../utils/apiError.js";

// =====================
// Thunks
// =====================

export const fetchHosts = createAsyncThunk(
    "noc/fetchHosts",
    async (_arg, { rejectWithValue }) => {
        try {
            const res = await api.get("/api/noc/hosts");
            return res.data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load hosts")));
        }
    }
);

export const fetchHostDetail = createAsyncThunk(
    "noc/fetchHostDetail",
    async (assetId, { rejectWithValue }) => {
        try {
            const res = await api.get(`/api/noc/hosts/${assetId}`);
            return res.data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load host")));
        }
    }
);

export const setHostCredential = createAsyncThunk(
    "noc/setHostCredential",
    async ({ assetId, payload }, { rejectWithValue }) => {
        try {
            const res = await api.put(`/api/noc/hosts/${assetId}/credential`, payload);
            return res.data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to save SNMP credential")));
        }
    }
);

export const deleteHostCredential = createAsyncThunk(
    "noc/deleteHostCredential",
    async (assetId, { rejectWithValue }) => {
        try {
            await api.delete(`/api/noc/hosts/${assetId}/credential`);
            return assetId;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to remove SNMP credential")));
        }
    }
);

export const pollHostNow = createAsyncThunk(
    "noc/pollHostNow",
    async (assetId, { dispatch, rejectWithValue }) => {
        try {
            const res = await api.post(`/api/noc/hosts/${assetId}/poll`);
            await dispatch(fetchHostDetail(assetId));
            return res.data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Poll failed")));
        }
    }
);

// "Poll all" runs in the background on the server (a few dozen devices take far longer than one
// HTTP request should wait), so the thunk follows its progress instead of holding the request.
const POLL_ALL_FOLLOW_MS = 2_000;
const POLL_ALL_MAX_WAIT_MS = 10 * 60 * 1000;

export const pollAllNow = createAsyncThunk(
    "noc/pollAllNow",
    async (_arg, { dispatch, rejectWithValue }) => {
        try {
            const started = await api.post("/api/noc/poll-all");
            // Counted from this sweep's start, so a long sweep still reports every host it polled.
            const since = started.data?.started_at;
            const deadline = Date.now() + POLL_ALL_MAX_WAIT_MS;
            let status = null;
            while (Date.now() < deadline) {
                await new Promise((resolve) => setTimeout(resolve, POLL_ALL_FOLLOW_MS));
                status = (await api.get("/api/noc/poll-all/status",
                    since ? { params: { since } } : undefined)).data;
                if (!status.running) break;
            }
            await dispatch(fetchHosts());
            return status ?? { polled_recently: 0 };
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Poll-all failed")));
        }
    }
);

// Backs the History card's time-range picker (see TimeRangePicker.jsx) - the
// server picks raw vs. the right rollup tier by how wide [from, to] is
// (NocService.pick_granularity), so this thunk just forwards whatever range
// the picker produced.
export const fetchHostMetric = createAsyncThunk(
    "noc/fetchHostMetric",
    async ({ assetId, metric, interfaceId, from, to }, { rejectWithValue }) => {
        try {
            const res = await api.get(`/api/noc/hosts/${assetId}/metrics`, {
                params: { metric, interface_id: interfaceId ?? undefined, from, to },
            });
            return res.data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load metric history")));
        }
    }
);

// =====================
// Slice
// =====================

const nocSlice = createSlice({
    name: "noc",
    initialState: {
        hosts: [],
        currentHost: null,
        isLoading: false,
        isPolling: false,
        error: null,
        successMessage: null,
        metricSeries: null,
        isLoadingMetric: false,
    },
    reducers: {
        clearMessages: (state) => {
            state.error = null;
            state.successMessage = null;
        },
    },
    extraReducers: (builder) => {
        builder
            .addCase(fetchHosts.pending, (state) => { state.isLoading = true; state.error = null; })
            .addCase(fetchHosts.fulfilled, (state, action) => { state.isLoading = false; state.hosts = action.payload; })
            .addCase(fetchHosts.rejected, (state, action) => { state.isLoading = false; state.error = action.payload; })

            .addCase(fetchHostDetail.pending, (state) => { state.isLoading = true; state.error = null; })
            .addCase(fetchHostDetail.fulfilled, (state, action) => { state.isLoading = false; state.currentHost = action.payload; })
            .addCase(fetchHostDetail.rejected, (state, action) => { state.isLoading = false; state.error = action.payload; })

            .addCase(setHostCredential.fulfilled, (state, action) => {
                if (state.currentHost) state.currentHost.credential = action.payload;
                state.successMessage = "SNMP credential saved.";
            })
            .addCase(setHostCredential.rejected, (state, action) => { state.error = action.payload; })

            .addCase(deleteHostCredential.fulfilled, (state) => {
                if (state.currentHost) state.currentHost.credential = null;
                state.successMessage = "SNMP credential removed.";
            })
            .addCase(deleteHostCredential.rejected, (state, action) => { state.error = action.payload; })

            .addCase(pollHostNow.pending, (state) => { state.isPolling = true; })
            .addCase(pollHostNow.fulfilled, (state, action) => {
                state.isPolling = false;
                state.successMessage = action.payload.message;
            })
            .addCase(pollHostNow.rejected, (state, action) => { state.isPolling = false; state.error = action.payload; })

            .addCase(pollAllNow.pending, (state) => { state.isPolling = true; })
            .addCase(pollAllNow.fulfilled, (state, action) => {
                state.isPolling = false;
                state.successMessage = t("Polled {{count}} host(s).", { count: action.payload.polled_recently ?? 0 });
            })
            .addCase(pollAllNow.rejected, (state, action) => { state.isPolling = false; state.error = action.payload; })

            .addCase(fetchHostMetric.pending, (state) => { state.isLoadingMetric = true; })
            .addCase(fetchHostMetric.fulfilled, (state, action) => {
                state.isLoadingMetric = false;
                state.metricSeries = action.payload;
            })
            .addCase(fetchHostMetric.rejected, (state, action) => {
                state.isLoadingMetric = false;
                state.metricSeries = null;
                state.error = action.payload;
            });
    },
});

export const { clearMessages } = nocSlice.actions;
export default nocSlice.reducer;
