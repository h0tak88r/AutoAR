import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { Settings } from "@/lib/types";

/**
 * True when Global proxy is configured while sandbox mode is required and the
 * runner explicitly reports that ARTEX_EGRESS_UPSTREAM_PROXY is not set.
 */
export function showSandboxGlobalProxyWarning(settings: Settings | undefined, proxyRouteKnown = true): boolean {
  if (!settings || !proxyRouteKnown) return false;
  return (
    Boolean(settings.global_proxy) &&
    settings.sandbox_mode === "required" &&
    settings.egress_upstream_proxy_configured === false
  );
}

/** On/off switches that save immediately (optimistic, reverted on failure). */
export type SettingsSwitches = {
  trafficCapture: boolean;
  agentTrafficBinding: boolean;
  /** Operation constraint injection scope (both on by default). */
  injectPlanner: boolean;
  injectWorker: boolean;
  /** Experimental: noa context compaction (off by default). */
  noaCompaction: boolean;
};

export type SettingsSwitch = keyof SettingsSwitches;

export type WebSearchSettings = {
  enabled: boolean;
  backend: string;
  proxy: string;
};

export type ApiKeyProvider = "brave" | "tavily" | "keenable";

/** A write-only search API key: whether one is stored, and what is typed into the input. */
export type ApiKeyField = { set: boolean; input: string };

export type RuntimeSettings = {
  pythonInterpreter: string;
  workers: string;
};

/** Text inputs saved by their own button; the server returns all of them with every save. */
export type SettingsInput = "webSearchProxy" | "pythonInterpreter" | "workers";

export type SystemSettingsPageState = {
  switches: SettingsSwitches;
  webSearch: WebSearchSettings;
  apiKeys: Record<ApiKeyProvider, ApiKeyField>;
  globalProxy: string;
  /**
   * True while the global proxy input holds an edit not yet saved. Settings
   * changes from elsewhere (the proxy pool) then leave the input alone.
   */
  globalProxyDirty: boolean;
  runtime: RuntimeSettings;
  /** Traffic retention in days, as typed; "0" keeps traffic forever. */
  trafficRetention: string;
  /** True while the retention input holds an edit not yet saved. */
  retentionDirty: boolean;
  /** Inputs that hold an edit not yet saved. */
  unsaved: Record<SettingsInput, boolean>;
};

export type SystemSettingsPageAction =
  /** saved names the input whose save returned these settings: it follows the stored value again. */
  | { type: "settingsLoaded"; settings: Settings; saved?: SettingsInput }
  | { type: "switchChanged"; key: SettingsSwitch; value: boolean }
  | { type: "webSearchChanged"; patch: Partial<WebSearchSettings> }
  | { type: "apiKeyInputChanged"; provider: ApiKeyProvider; input: string }
  | { type: "apiKeySaved"; provider: ApiKeyProvider; settings: Settings }
  | { type: "globalProxyChanged"; value: string }
  /** The cached global proxy changed (the proxy pool activated an entry, or a save settled). */
  | { type: "globalProxySynced"; value: string }
  /** The global proxy input was saved: it follows the stored value again. */
  | { type: "globalProxySaved"; value: string }
  | { type: "retentionChanged"; value: string }
  | { type: "retentionSaved"; days: number }
  | { type: "runtimeChanged"; patch: Partial<RuntimeSettings> };

export const initialSystemSettingsPageState: SystemSettingsPageState = {
  switches: {
    trafficCapture: false,
    agentTrafficBinding: false,
    injectPlanner: true,
    injectWorker: true,
    noaCompaction: false,
  },
  webSearch: { enabled: false, backend: "ddgs", proxy: "" },
  apiKeys: {
    brave: { set: false, input: "" },
    tavily: { set: false, input: "" },
    keenable: { set: false, input: "" },
  },
  globalProxy: "",
  globalProxyDirty: false,
  runtime: { pythonInterpreter: "", workers: "3" },
  trafficRetention: "0",
  retentionDirty: false,
  unsaved: { webSearchProxy: false, pythonInterpreter: false, workers: false },
};

function setApiKey(state: SystemSettingsPageState, provider: ApiKeyProvider, patch: Partial<ApiKeyField>) {
  const next = mergePatch(state.apiKeys[provider], patch);
  return next === state.apiKeys[provider] ? state : { ...state, apiKeys: { ...state.apiKeys, [provider]: next } };
}

function markUnsaved(state: SystemSettingsPageState, patch: Partial<SystemSettingsPageState["unsaved"]>) {
  return setSlice(state, "unsaved", mergePatch(state.unsaved, patch));
}

/** Copies server settings into the form, except unsaved edits and typed API keys (the server never returns those). */
function applySettings(state: SystemSettingsPageState, s: Settings): SystemSettingsPageState {
  let next = setSlice(
    state,
    "switches",
    mergePatch(state.switches, {
      trafficCapture: !!s.traffic_capture,
      agentTrafficBinding: !!s.agent_traffic_binding,
      injectPlanner: s.constraints_inject_planner !== false,
      injectWorker: s.constraints_inject_worker !== false,
      noaCompaction: !!s.noa_compaction,
    }),
  );
  next = setSlice(
    next,
    "webSearch",
    mergePatch(next.webSearch, {
      enabled: !!s.web_search_enabled,
      backend: s.web_search_backend || "ddgs",
      ...(!state.unsaved.webSearchProxy && { proxy: s.web_search_proxy ?? "" }),
    }),
  );
  next = setApiKey(next, "brave", { set: !!s.brave_key_set });
  next = setApiKey(next, "tavily", { set: !!s.tavily_key_set });
  next = setApiKey(next, "keenable", { set: !!s.keenable_key_set });
  // The global proxy draft is not taken from here: a save's response may
  // carry an older proxy than the cache. globalProxySynced sets it from the
  // committed cache value.
  if (!state.retentionDirty) {
    next = setSlice(next, "trafficRetention", String(s.traffic_retention_days ?? 0));
  }
  return setSlice(
    next,
    "runtime",
    mergePatch(next.runtime, {
      ...(!state.unsaved.pythonInterpreter && { pythonInterpreter: s.python_interpreter ?? "" }),
      ...(!state.unsaved.workers && { workers: String(s.workers ?? 3) }),
    }),
  );
}

export function systemSettingsPageReducer(
  state: SystemSettingsPageState,
  action: SystemSettingsPageAction,
): SystemSettingsPageState {
  switch (action.type) {
    case "settingsLoaded":
      return applySettings(action.saved ? markUnsaved(state, { [action.saved]: false }) : state, action.settings);
    case "switchChanged":
      return setSlice(state, "switches", mergePatch(state.switches, { [action.key]: action.value }));
    case "webSearchChanged": {
      const next = setSlice(state, "webSearch", mergePatch(state.webSearch, action.patch));
      return "proxy" in action.patch ? markUnsaved(next, { webSearchProxy: true }) : next;
    }
    case "retentionChanged": {
      const next = setSlice(state, "trafficRetention", action.value);
      return setSlice(next, "retentionDirty", true);
    }
    case "retentionSaved": {
      const next = setSlice(state, "trafficRetention", String(action.days));
      return setSlice(next, "retentionDirty", false);
    }
    case "apiKeyInputChanged":
      return setApiKey(state, action.provider, { input: action.input });
    case "apiKeySaved":
      return setApiKey(applySettings(state, action.settings), action.provider, { input: "" });
    case "globalProxyChanged": {
      const next = setSlice(state, "globalProxy", action.value);
      return setSlice(next, "globalProxyDirty", true);
    }
    case "globalProxySynced":
      return state.globalProxyDirty ? state : setSlice(state, "globalProxy", action.value);
    case "globalProxySaved":
      return setSlice(setSlice(state, "globalProxyDirty", false), "globalProxy", action.value);
    case "runtimeChanged": {
      const next = setSlice(state, "runtime", mergePatch(state.runtime, action.patch));
      return markUnsaved(next, Object.fromEntries(Object.keys(action.patch).map((input) => [input, true])));
    }
  }
}
