/**
 * Redux slice: inventory agents, enrolment tokens and their settings.
 */
import { createSlice, createAsyncThunk } from "@reduxjs/toolkit";
import api from "../config/api.js";
import { t } from "../i18n";
import { apiErrorDetail } from "../utils/apiError.js";

export const fetchAgents = createAsyncThunk(
    "agent/fetchAgents",
    async (_arg, { rejectWithValue }) => {
        try {
            return (await api.get("/api/agent/agents")).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load the agents")));
        }
    }
);

export const fetchDownloads = createAsyncThunk(
    "agent/fetchDownloads",
    async (_arg, { rejectWithValue }) => {
        try {
            return (await api.get("/api/agent/downloads")).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to check the agent downloads")));
        }
    }
);

export const downloadAgent = createAsyncThunk(
    "agent/downloadAgent",
    async ({ platform, filename }, { rejectWithValue }) => {
        try {
            const { data } = await api.get(`/api/agent/download/${encodeURIComponent(platform)}`, {
                responseType: "blob",
            });
            const url = URL.createObjectURL(data);
            const link = document.createElement("a");
            link.href = url;
            link.download = filename;
            document.body.appendChild(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to check the agent downloads")));
        }
    }
);

export const fetchTokens = createAsyncThunk(
    "agent/fetchTokens",
    async (_arg, { rejectWithValue }) => {
        try {
            return (await api.get("/api/agent/tokens")).data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to load the enrolment tokens")));
        }
    }
);

export const createToken = createAsyncThunk(
    "agent/createToken",
    async ({ label, hours }, { dispatch, rejectWithValue }) => {
        try {
            const res = await api.post("/api/agent/tokens", { label, hours });
            await dispatch(fetchTokens());
            return res.data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to create the enrolment token")));
        }
    }
);

export const deleteToken = createAsyncThunk(
    "agent/deleteToken",
    async (id, { dispatch, rejectWithValue }) => {
        try {
            await api.delete(`/api/agent/tokens/${id}`);
            await dispatch(fetchTokens());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to delete the enrolment token")));
        }
    }
);

export const fetchSettings = createAsyncThunk(
    "agent/fetchSettings",
    async (_arg, { rejectWithValue }) => {
        try {
            return (await api.get("/api/agent/settings", { skipPermissionToast: true })).data;
        } catch (err) {
            // Scoped operators can still see their machines, not organization-wide settings.
            if (err.response?.status === 403) return null;
            return rejectWithValue(apiErrorDetail(err, t("Failed to load the agent settings")));
        }
    }
);

export const saveSettings = createAsyncThunk(
    "agent/saveSettings",
    async (payload, { dispatch, rejectWithValue }) => {
        try {
            const res = await api.put("/api/agent/settings", payload);
            await dispatch(fetchSettings());
            return res.data;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Failed to save the agent settings")));
        }
    }
);

export const revokeAgent = createAsyncThunk(
    "agent/revokeAgent",
    async ({ id, reason }, { dispatch, rejectWithValue }) => {
        try {
            await api.post(`/api/agent/agents/${id}/revoke`, { reason: reason || null });
            await dispatch(fetchAgents());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Revoking the agent failed")));
        }
    }
);

export const deleteAgent = createAsyncThunk(
    "agent/deleteAgent",
    async (id, { dispatch, rejectWithValue }) => {
        try {
            await api.delete(`/api/agent/agents/${id}`);
            await dispatch(fetchAgents());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Deleting the agent failed")));
        }
    }
);

export const linkAgent = createAsyncThunk(
    "agent/linkAgent",
    async ({ id, assetId }, { dispatch, rejectWithValue }) => {
        try {
            await api.post(`/api/agent/agents/${id}/link`, { asset_id: assetId ?? null });
            await dispatch(fetchAgents());
            return true;
        } catch (err) {
            return rejectWithValue(apiErrorDetail(err, t("Linking the agent failed")));
        }
    }
);

const agentSlice = createSlice({
    name: "agent",
    initialState: {
        agents: [],
        downloads: [],
        tokens: [],
        settings: null,
        createdToken: null,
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
        clearCreatedToken: (state) => { state.createdToken = null; },
    },
    extraReducers: (builder) => {
        builder
            .addCase(fetchAgents.pending, (state) => { state.isLoading = true; })
            .addCase(fetchAgents.fulfilled, (state, action) => {
                state.isLoading = false;
                state.agents = action.payload;
            })
            .addCase(fetchAgents.rejected, (state, action) => {
                state.isLoading = false;
                state.error = action.payload;
            })

            .addCase(fetchTokens.fulfilled, (state, action) => { state.tokens = action.payload; })
            .addCase(fetchTokens.rejected, (state, action) => { state.error = action.payload; })

            .addCase(createToken.fulfilled, (state, action) => {
                state.createdToken = action.payload;
                state.successMessage = t("Token created. It is shown once - copy it now.");
            })
            .addCase(createToken.rejected, (state, action) => { state.error = action.payload; })

            .addCase(deleteToken.fulfilled, (state) => {
                state.successMessage = t("Token deleted.");
            })
            .addCase(deleteToken.rejected, (state, action) => { state.error = action.payload; })

            .addCase(fetchSettings.fulfilled, (state, action) => { state.settings = action.payload; })
            .addCase(fetchSettings.rejected, (state, action) => { state.error = action.payload; })

            .addCase(saveSettings.pending, (state) => { state.isSaving = true; })
            .addCase(saveSettings.fulfilled, (state) => {
                state.isSaving = false;
                state.successMessage = t("Settings saved.");
            })
            .addCase(saveSettings.rejected, (state, action) => {
                state.isSaving = false;
                state.error = action.payload;
            })

            .addCase(revokeAgent.fulfilled, (state) => {
                state.successMessage = t("The agent is revoked; its key is no longer accepted.");
            })
            .addCase(revokeAgent.rejected, (state, action) => { state.error = action.payload; })

            .addCase(deleteAgent.fulfilled, (state) => {
                state.successMessage = t("The agent is removed. Its asset stays.");
            })
            .addCase(deleteAgent.rejected, (state, action) => { state.error = action.payload; })

            .addCase(fetchDownloads.fulfilled, (state, action) => {
                state.downloads = action.payload?.platforms || [];
            })
            .addCase(downloadAgent.rejected, (state, action) => { state.error = action.payload; })

            .addCase(linkAgent.fulfilled, (state) => {
                state.successMessage = t("The agent is linked to the asset.");
            })
            .addCase(linkAgent.rejected, (state, action) => { state.error = action.payload; });
    },
});

export const { clearMessages, clearCreatedToken } = agentSlice.actions;
export default agentSlice.reducer;
