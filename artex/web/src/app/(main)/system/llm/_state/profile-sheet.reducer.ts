import type { LLMModelLimits, LLMProfile, LLMRetryOverride } from "@/lib/types";

import { type ModelPreset, modelLimitsFor } from "./model-catalog";

export function profileTimeoutInput(profile: Partial<LLMProfile> | null): string {
  return String(profile?.request_timeout_seconds ?? 0);
}

export function profileTimeoutUpdate(profile: Partial<LLMProfile> | null, seconds: number): number | undefined {
  // An unchanged field must not overwrite a newer value from another editor.
  return profile && seconds === (profile.request_timeout_seconds ?? 0) ? undefined : seconds;
}

export function profileTimeoutConfirmed(sent: number | undefined, received: number | undefined): boolean {
  return sent === undefined || received === sent;
}

export function profileTimeoutSaveStatus(draft: number, sent: number | undefined, received: number | undefined) {
  if (!profileTimeoutConfirmed(sent, received)) return "unconfirmed";
  return received !== undefined && received !== draft ? "changed" : "saved";
}

export function profileAffinityModes(
  profile?: Partial<LLMProfile> | null,
): Pick<ProfileForm, "sessionHeaderMode" | "sessionRecoveryMode" | "promptCacheKeyMode"> {
  return {
    sessionHeaderMode: profile?.session_header_mode ?? (profile?.session_header_key?.trim() ? "custom" : "off"),
    sessionRecoveryMode: profile?.session_recovery_mode ?? "off",
    promptCacheKeyMode: profile?.prompt_cache_key_mode ?? "off",
  };
}

// LLM profile formats. The default in the create form is "anthropic"; "ollama" is the
// keyless local-server format (base URL defaults to http://127.0.0.1:11434/v1).
export type ProfileFormat = "anthropic" | "openai" | "openai-responses" | "ollama" | "bedrock-gateway";

export type ProfileForm = {
  name: string;
  format: ProfileFormat;
  /** The "Custom OpenAI-compatible" preset: UI-only, selects the openai format, never stored. */
  compatPreset: boolean;
  model: string;
  baseUrl: string;
  proxy: string;
  apiKey: string;
  rps: string;
  rpm: string;
  /** Context window (K tokens); 0 = default 200K. */
  cw: string;
  /** Existing or manually edited context values always win until explicitly changed. */
  contextMode: "manual" | "detect" | "catalog";
  limits?: LLMModelLimits;
  catalogFormat?: ModelPreset["format"];
  /** EUR per 1M tokens; "0" = unset. */
  prices: { input: string; output: string; cacheRead: string; cacheWrite: string };
  thinkingType: string;
  effort: string;
  /** Pool order; higher = tried earlier. */
  priority: string;
  poolExclude: boolean;
  /** true = streaming (default); false = non-streaming. */
  streaming: boolean;
  /** Per-reply output cap; 0 = not sent. */
  maxTokens: string;
  /** Which field name carries the cap; the "none" sentinel = max_tokens. */
  maxTokensField: string;
  /** Per-request HTTP timeout in seconds; 0 = inherit server limits, -1 = no timeout. */
  requestTimeout: string;
  /** Additional top-level OpenAI Responses arguments as a JSON object. */
  extraBody: string;
  sessionHeaderMode: NonNullable<LLMProfile["session_header_mode"]>;
  sessionRecoveryMode: NonNullable<LLMProfile["session_recovery_mode"]>;
  promptCacheKeyMode: NonNullable<LLMProfile["prompt_cache_key_mode"]>;
  /** Custom session header name; only sent in custom mode. */
  sessionHeaderKey: string;
  /** Custom User-Agent; empty = keep the default UA. */
  userAgent: string;
  customHeaders: string;
  clearCustomHeaders: boolean;
  /** Retry override for this profile; all 0 = follow the global. */
  retry: LLMRetryOverride;
};

export type ModelPicker = {
  items: string[];
  limits?: Record<string, LLMModelLimits>;
  open: boolean;
  /** Filter text for the loaded list; reset on open/close. */
  query: string;
};

export type ProfileSheetState = {
  form: ProfileForm;
  keyHint: string;
  models: ModelPicker;
};

export type ProfileSheetAction =
  | { type: "opened"; form: ProfileForm; keyHint: string }
  | {
      type: "formFieldChanged";
      patch: Partial<Omit<ProfileForm, "customHeaders" | "clearCustomHeaders">>;
    }
  /** Typing new headers cancels "clear saved headers". */
  | { type: "customHeadersChanged"; customHeaders: string }
  /** Ticking "clear saved headers" empties the typed headers. */
  | { type: "clearCustomHeadersChanged"; clear: boolean }
  | { type: "modelsLoadStarted" }
  | { type: "modelsLoaded"; models: string[]; limits?: Record<string, LLMModelLimits>; silent?: boolean }
  | { type: "catalogPicked"; preset: ModelPreset; isNew: boolean }
  | { type: "useSuggestedContext" }
  | { type: "modelsOpenChanged"; open: boolean }
  | { type: "modelQueryChanged"; query: string }
  | { type: "modelPicked"; model: string };

const CLOSED_PICKER: ModelPicker = { items: [], open: false, query: "" };

export function createProfileSheetState(form: ProfileForm, keyHint: string): ProfileSheetState {
  return { form, keyHint, models: CLOSED_PICKER };
}

export function profileSheetReducer(state: ProfileSheetState, action: ProfileSheetAction): ProfileSheetState {
  switch (action.type) {
    case "opened":
      return { ...state, form: action.form, keyHint: action.keyHint, models: CLOSED_PICKER };
    case "formFieldChanged": {
      const { patch } = action;
      const form = { ...state.form, ...patch };
      if (patch.cw !== undefined) form.contextMode = "manual";
      if (form.model !== state.form.model) form.catalogFormat = undefined;
      if (form.contextMode === "catalog" && (form.model !== state.form.model || form.format !== state.form.format)) {
        form.contextMode = "detect";
      }
      const routeChanged =
        form.format !== state.form.format ||
        form.baseUrl !== state.form.baseUrl ||
        form.proxy !== state.form.proxy ||
        form.apiKey !== state.form.apiKey;
      const models = routeChanged ? CLOSED_PICKER : state.models;
      if (routeChanged || form.model !== state.form.model) form.limits = modelLimitsFor(models.limits, form.model);
      return { ...state, form, models };
    }
    case "customHeadersChanged":
      return { ...state, form: { ...state.form, customHeaders: action.customHeaders, clearCustomHeaders: false } };
    case "clearCustomHeadersChanged": {
      const customHeaders = action.clear ? "" : state.form.customHeaders;
      return { ...state, form: { ...state.form, clearCustomHeaders: action.clear, customHeaders } };
    }
    case "modelsLoadStarted":
      return { ...state, models: { ...CLOSED_PICKER, open: state.models.open } };
    case "modelsLoaded":
      return {
        ...state,
        form: { ...state.form, limits: modelLimitsFor(action.limits, state.form.model) },
        models: {
          items: action.models,
          ...(action.limits && { limits: action.limits }),
          query: state.models.query,
          open: !action.silent,
        },
      };
    case "modelsOpenChanged":
      return {
        ...state,
        models: { ...state.models, open: action.open, query: action.open ? state.models.query : "" },
      };
    case "modelQueryChanged":
      return { ...state, models: { ...state.models, query: action.query } };
    case "useSuggestedContext":
      return { ...state, form: { ...state.form, contextMode: "catalog", cw: "0" } };
    case "catalogPicked": {
      const { form } = state;
      const { id, format } = action.preset;
      // Never reroute a configured endpoint or a credential when choosing a model.
      const separateDeployment = form.format === "ollama" || form.format === "bedrock-gateway";
      const setFormat =
        action.isNew && !form.baseUrl.trim() && !form.apiKey && !form.customHeaders && !separateDeployment;
      const compatible = format === "compatible";
      const defaultMode = separateDeployment ? "detect" : "catalog";
      const models = setFormat ? CLOSED_PICKER : state.models;
      return {
        ...state,
        form: {
          ...form,
          model: id,
          catalogFormat: format,
          ...(setFormat && { format: compatible ? "openai" : format, compatPreset: compatible }),
          contextMode: form.contextMode === "manual" ? "manual" : defaultMode,
          limits: modelLimitsFor(models.limits, id),
        },
        models,
      };
    }
    case "modelPicked": {
      const changed = state.form.model !== action.model;
      const contextMode = changed && state.form.contextMode === "catalog" ? "detect" : state.form.contextMode;
      return {
        ...state,
        form: {
          ...state.form,
          model: action.model,
          contextMode,
          catalogFormat: changed ? undefined : state.form.catalogFormat,
          limits: modelLimitsFor(state.models.limits, action.model),
        },
        models: { ...state.models, open: false },
      };
    }
  }
}
