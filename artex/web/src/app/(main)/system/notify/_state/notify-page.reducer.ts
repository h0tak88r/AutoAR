import type { NotificationChannel, NotificationMeta, Settings } from "@/lib/types";

import type { ChannelForm } from "../_components/channel-fields";

export type ChannelEditor = {
  open: boolean;
  /** Channel being edited; null = adding a new one. */
  editing: NotificationChannel | null;
  form: ChannelForm;
};

export type GlobalSettings = {
  baseURL: string;
  digestMin: string;
  /** Message render limits; only exposed through /api/settings. */
  summaryMax: string;
  assetsMax: string;
};

type NotificationSettings = Pick<
  Settings,
  "notify_public_base_url" | "notify_digest_interval_min" | "notify_summary_max_runes" | "notify_assets_max_shown"
>;

export type NotifyPageState = {
  editor: ChannelEditor;
  globals: GlobalSettings;
  globalLoad: "loading" | "ready" | "failed";
};

export type NotifyPageAction =
  | { type: "newChannelOpened"; form: ChannelForm }
  | { type: "editChannelOpened"; channel: NotificationChannel }
  | { type: "editorOpenChanged"; open: boolean }
  | { type: "formFieldChanged"; patch: Partial<ChannelForm> }
  | { type: "formConfigChanged"; key: string; value: unknown }
  | { type: "globalsChanged"; patch: Partial<GlobalSettings> }
  | { type: "globalsLoaded"; meta: NotificationMeta; settings: NotificationSettings }
  | { type: "globalsLoadFailed" }
  | { type: "globalsRetried" }
  | { type: "globalsSaved"; settings: NotificationSettings };

/** `emptyForm` lives with the channel field table (which needs i18n), so the page passes the initial form in. */
export function initNotifyPageState(form: ChannelForm): NotifyPageState {
  return {
    editor: { open: false, editing: null, form },
    globals: { baseURL: "", digestMin: "", summaryMax: "", assetsMax: "" },
    globalLoad: "loading",
  };
}

function formFromChannel(ch: NotificationChannel): ChannelForm {
  // filter is a Go struct on the backend and always serializes as an object (never null), so no fallback is needed.
  const f = ch.filter;
  return {
    name: ch.name,
    kind: ch.kind,
    mode: ch.mode,
    enabled: ch.enabled,
    ratePerMin: String(ch.rate_per_min),
    // Credentials in the backend-echoed config are masked values; put them into the form as-is and send them back
    // as-is on submit, which tells the backend to keep the stored values.
    config: { ...ch.config },
    minSeverity: f.min_severity ?? "",
    includeText: (f.vulnclass_include ?? []).join("\n"),
    excludeText: (f.vulnclass_exclude ?? []).join("\n"),
    taskIDsText: (f.task_ids ?? []).join(","),
    assetIDsText: (f.asset_ids ?? []).join(","),
    onStatusChange: f.on_status_change ?? false,
  };
}

export function notifyPageReducer(state: NotifyPageState, action: NotifyPageAction): NotifyPageState {
  switch (action.type) {
    case "newChannelOpened":
      return { ...state, editor: { open: true, editing: null, form: action.form } };
    case "editChannelOpened":
      return { ...state, editor: { open: true, editing: action.channel, form: formFromChannel(action.channel) } };
    case "editorOpenChanged":
      if (action.open === state.editor.open) return state;
      return { ...state, editor: { ...state.editor, open: action.open } };
    case "formFieldChanged":
      return { ...state, editor: { ...state.editor, form: { ...state.editor.form, ...action.patch } } };
    case "formConfigChanged": {
      const { form } = state.editor;
      return {
        ...state,
        editor: { ...state.editor, form: { ...form, config: { ...form.config, [action.key]: action.value } } },
      };
    }
    case "globalsChanged":
      if (state.globalLoad !== "ready") return state;
      return { ...state, globals: { ...state.globals, ...action.patch } };
    case "globalsLoaded":
      if (state.globalLoad === "ready") return state;
      return {
        ...state,
        globalLoad: "ready",
        globals: {
          baseURL: action.meta.public_base_url,
          digestMin: String(action.meta.digest_interval_min),
          summaryMax: String(action.settings.notify_summary_max_runes ?? ""),
          assetsMax: String(action.settings.notify_assets_max_shown ?? ""),
        },
      };
    case "globalsLoadFailed":
      return state.globalLoad === "loading" ? { ...state, globalLoad: "failed" } : state;
    case "globalsRetried":
      return state.globalLoad === "failed" ? { ...state, globalLoad: "loading" } : state;
    case "globalsSaved": {
      const { settings } = action;
      return {
        ...state,
        globals: {
          baseURL: settings.notify_public_base_url ?? state.globals.baseURL,
          digestMin: String(settings.notify_digest_interval_min ?? state.globals.digestMin),
          summaryMax: String(settings.notify_summary_max_runes ?? state.globals.summaryMax),
          assetsMax: String(settings.notify_assets_max_shown ?? state.globals.assetsMax),
        },
      };
    }
  }
}
