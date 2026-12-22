import type { LLMProfile, LLMRetryOverride } from "@/lib/types";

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
  | { type: "modelsLoaded"; models: string[] }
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
    case "formFieldChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "customHeadersChanged":
      return { ...state, form: { ...state.form, customHeaders: action.customHeaders, clearCustomHeaders: false } };
    case "clearCustomHeadersChanged": {
      const customHeaders = action.clear ? "" : state.form.customHeaders;
      return { ...state, form: { ...state.form, clearCustomHeaders: action.clear, customHeaders } };
    }
    case "modelsLoadStarted":
      return { ...state, models: { ...state.models, items: [], query: "" } };
    case "modelsLoaded":
      return { ...state, models: { ...state.models, items: action.models, open: true } };
    case "modelsOpenChanged":
      return {
        ...state,
        models: { ...state.models, open: action.open, query: action.open ? state.models.query : "" },
      };
    case "modelQueryChanged":
      return { ...state, models: { ...state.models, query: action.query } };
    case "modelPicked":
      return { ...state, form: { ...state.form, model: action.model }, models: { ...state.models, open: false } };
  }
}
