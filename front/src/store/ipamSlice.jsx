/**
 * Redux slice: the address register - networks, what is in them, and what does
 * not add up.
 */
import { createSlice, createAsyncThunk } from "@reduxjs/toolkit";
import api from "../config/api.js";
import { t } from "../i18n";
import { apiErrorDetail } from "../utils/apiError.js";

export const fetchSummary = createAsyncThunk(
    "ipam/fetchSummary",
    async (_arg, { rejectWithValue }) => {
        try {
            return (await api.get("/api/ipam/summary")).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load the address summary")));
        }
    }
);

export const fetchNetworks = createAsyncThunk(
    "ipam/fetchNetworks",
    async (_arg, { rejectWithValue }) => {
        try {
            return (await api.get("/api/ipam/networks")).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load the networks")));
        }
    }
);

export const fetchFindings = createAsyncThunk(
    "ipam/fetchFindings",
    async (_arg, { rejectWithValue }) => {
        try {
            return (await api.get("/api/ipam/findings")).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load what does not add up")));
        }
    }
);

export const fetchNetwork = createAsyncThunk(
    "ipam/fetchNetwork",
    async (id, { rejectWithValue }) => {
        try {
            return (await api.get(`/api/ipam/networks/${id}`)).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load the network")));
        }
    }
);

export const createNetwork = createAsyncThunk(
    "ipam/createNetwork",
    async (payload, { dispatch, rejectWithValue }) => {
        try {
            await api.post("/api/ipam/networks", payload);
            await dispatch(fetchNetworks());
            await dispatch(fetchSummary());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to save the network")));
        }
    }
);

export const updateNetwork = createAsyncThunk(
    "ipam/updateNetwork",
    async ({ id, payload }, { dispatch, rejectWithValue }) => {
        try {
            await api.put(`/api/ipam/networks/${id}`, payload);
            await dispatch(fetchNetworks());
            await dispatch(fetchSummary());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to save the network")));
        }
    }
);

export const deleteNetwork = createAsyncThunk(
    "ipam/deleteNetwork",
    async (id, { dispatch, rejectWithValue }) => {
        try {
            await api.delete(`/api/ipam/networks/${id}`);
            await dispatch(fetchNetworks());
            await dispatch(fetchSummary());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to delete the network")));
        }
    }
);

export const addReservation = createAsyncThunk(
    "ipam/addReservation",
    async ({ subnetId, payload }, { dispatch, rejectWithValue }) => {
        try {
            await api.post(`/api/ipam/networks/${subnetId}/reservations`, payload);
            await dispatch(fetchNetwork(subnetId));
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to save the reservation")));
        }
    }
);

export const deleteReservation = createAsyncThunk(
    "ipam/deleteReservation",
    async ({ id, subnetId }, { dispatch, rejectWithValue }) => {
        try {
            await api.delete(`/api/ipam/reservations/${id}`);
            await dispatch(fetchNetwork(subnetId));
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to delete the reservation")));
        }
    }
);

const ipamSlice = createSlice({
    name: "ipam",
    initialState: {
        summary: null,
        networks: [],
        findings: [],
        current: null,
        isLoading: false,
        isSaving: false,
        error: null,
        successMessage: null,
    },
    reducers: {
        clearMessages: (state) => {
            state.error = null;
            state.successMessage = null;
        },
        clearCurrent: (state) => { state.current = null; },
    },
    extraReducers: (builder) => {
        builder
            .addCase(fetchSummary.fulfilled, (state, action) => { state.summary = action.payload; })
            .addCase(fetchSummary.rejected, (state, action) => { state.error = action.payload; })

            .addCase(fetchNetworks.pending, (state) => { state.isLoading = true; })
            .addCase(fetchNetworks.fulfilled, (state, action) => {
                state.isLoading = false;
                state.networks = action.payload;
            })
            .addCase(fetchNetworks.rejected, (state, action) => {
                state.isLoading = false;
                state.error = action.payload;
            })

            .addCase(fetchFindings.fulfilled, (state, action) => { state.findings = action.payload; })
            .addCase(fetchFindings.rejected, (state, action) => { state.error = action.payload; })

            .addCase(fetchNetwork.fulfilled, (state, action) => { state.current = action.payload; })
            .addCase(fetchNetwork.rejected, (state, action) => { state.error = action.payload; })

            .addCase(createNetwork.pending, (state) => { state.isSaving = true; state.error = null; })
            .addCase(createNetwork.fulfilled, (state) => {
                state.isSaving = false;
                state.successMessage = t("Network added.");
            })
            .addCase(createNetwork.rejected, (state, action) => {
                state.isSaving = false;
                state.error = action.payload;
            })

            .addCase(updateNetwork.fulfilled, (state) => {
                state.successMessage = t("Network saved.");
            })
            .addCase(updateNetwork.rejected, (state, action) => { state.error = action.payload; })

            .addCase(deleteNetwork.fulfilled, (state) => {
                state.successMessage = t("Network deleted. The assets are untouched.");
            })
            .addCase(deleteNetwork.rejected, (state, action) => { state.error = action.payload; })

            .addCase(addReservation.fulfilled, (state) => {
                state.successMessage = t("Reservation saved.");
            })
            .addCase(addReservation.rejected, (state, action) => { state.error = action.payload; })

            .addCase(deleteReservation.fulfilled, (state) => {
                state.successMessage = t("Reservation deleted.");
            })
            .addCase(deleteReservation.rejected, (state, action) => { state.error = action.payload; });
    },
});

export const { clearMessages, clearCurrent } = ipamSlice.actions;
export default ipamSlice.reducer;
