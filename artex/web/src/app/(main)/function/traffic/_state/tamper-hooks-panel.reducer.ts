import { rebaseDraft } from "@/lib/reducers/draft";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type {
  TamperDryRunResult,
  TamperHook,
  TamperHookMatchers,
  TamperHookPhase,
  TamperHookVersion,
} from "@/lib/types";

/** Create / edit dialog form. */
export interface EditorState {
  mode: "create" | "edit";
  id?: number;
  enabled: boolean;
  name: string;
  phase: TamperHookPhase;
  priority: string;
  note: string;
  methods: string;
  host: string;
  urlRegex: string;
  headers: string;
  bodyRegex: string;
  status: string;
  respHeaders: string;
  respBodyRegex: string;
  source: string;
  definitionEdited?: boolean;
}

export interface DryRunTarget {
  label: string;
  hookId?: number;
  inline?: {
    name: string;
    phase: TamperHookPhase;
    matchers: TamperHookMatchers;
    source: string;
  };
}

/** Versions sheet and its rollback confirmation. */
export type HookVersions = {
  /** Hook whose history is shown; null = sheet closed. */
  hook: TamperHook | null;
  /** Version whose source is expanded. */
  expanded: number | null;
  rollbackTarget: TamperHookVersion | null;
};

/** Editable synthetic HTTP message fed to the dry-run (also filled from a recorded exchange). */
export type DryRunInput = {
  method: string;
  url: string;
  reqHeaders: string;
  reqBody: string;
  status: string;
  respHeaders: string;
  respBody: string;
};

export type HookDryRun = {
  /** null = sheet closed. */
  target: DryRunTarget | null;
  inputMode: "synthetic" | "exchange";
  exchangeId: string;
  loadingExchange: boolean;
  exchangeWarning: string | null;
  input: DryRunInput;
  running: boolean;
  error: string | null;
  result: TamperDryRunResult | null;
};

export type TamperHooksPanelState = {
  /** Create / edit dialog form; null = dialog closed. */
  editor: EditorState | null;
  /** Hook awaiting delete confirmation; null = confirmation closed. */
  deleteTarget: TamperHook | null;
  versionHistory: HookVersions;
  dryRun: HookDryRun;
};

export type TamperHooksPanelAction =
  | { type: "editorOpened"; form: EditorState }
  | { type: "editorFieldsChanged"; patch: Partial<EditorState> }
  | { type: "editorRebased"; base: EditorState; next: EditorState }
  | { type: "editorClosed" }
  | { type: "deleteRequested"; hook: TamperHook }
  | { type: "deleteDialogClosed" }
  | { type: "versionsOpened"; hook: TamperHook }
  | { type: "versionHistoryChanged"; patch: Partial<HookVersions> }
  | { type: "rolledBack"; hook: TamperHook }
  | { type: "dryRunOpened"; target: DryRunTarget }
  | { type: "dryRunChanged"; patch: Partial<HookDryRun> }
  | { type: "dryRunInputChanged"; patch: Partial<DryRunInput> }
  | { type: "exchangeLoadStarted" }
  | { type: "exchangeLoaded"; input: DryRunInput; warning: string | null }
  | { type: "exchangeLoadFailed"; error: string }
  | { type: "exchangeLoadFinished" }
  | { type: "dryRunStarted" }
  | { type: "dryRunSucceeded"; result: TamperDryRunResult }
  | { type: "dryRunFailed"; error: string }
  | { type: "dryRunFinished" };

export const initialTamperHooksPanelState: TamperHooksPanelState = {
  editor: null,
  deleteTarget: null,
  versionHistory: { hook: null, expanded: null, rollbackTarget: null },
  dryRun: {
    target: null,
    inputMode: "synthetic",
    exchangeId: "",
    loadingExchange: false,
    exchangeWarning: null,
    input: {
      method: "GET",
      url: "https://example.test/api/v1/items",
      reqHeaders: "Accept: application/json",
      reqBody: "",
      status: "200",
      respHeaders: "Content-Type: application/json",
      respBody: '{"ok":true}',
    },
    running: false,
    error: null,
    result: null,
  },
};

const HOOK_DEFINITION = [
  "phase",
  "methods",
  "host",
  "urlRegex",
  "headers",
  "bodyRegex",
  "status",
  "respHeaders",
  "respBodyRegex",
  "source",
] as const;

function rebaseEditor(draft: EditorState, base: EditorState, next: EditorState): EditorState {
  const definition = Object.fromEntries(HOOK_DEFINITION.map((key) => [key, draft[key]]));
  return { ...rebaseDraft(draft, base, next), ...(draft.definitionEdited && definition) };
}

export function tamperHooksPanelReducer(
  state: TamperHooksPanelState,
  action: TamperHooksPanelAction,
): TamperHooksPanelState {
  switch (action.type) {
    case "editorOpened":
      return { ...state, editor: action.form };
    case "editorFieldsChanged":
      if (!state.editor) return state;
      return {
        ...state,
        editor: {
          ...state.editor,
          ...action.patch,
          definitionEdited: HOOK_DEFINITION.some((key) => key in action.patch) ? true : state.editor.definitionEdited,
        },
      };
    case "editorRebased":
      if (!state.editor) return state;
      return setSlice(state, "editor", rebaseEditor(state.editor, action.base, action.next));
    case "editorClosed":
      return { ...state, editor: null };
    case "deleteRequested":
      return { ...state, deleteTarget: action.hook };
    case "deleteDialogClosed":
      return { ...state, deleteTarget: null };
    case "versionsOpened":
      return {
        ...state,
        versionHistory: { ...state.versionHistory, hook: action.hook, expanded: null },
      };
    case "versionHistoryChanged":
      return setSlice(state, "versionHistory", mergePatch(state.versionHistory, action.patch));
    case "rolledBack":
      return { ...state, versionHistory: { ...state.versionHistory, rollbackTarget: null, hook: action.hook } };
    case "dryRunOpened":
      // Keeps the input fields and mode from the last run; clears its outcome.
      return {
        ...state,
        dryRun: { ...state.dryRun, target: action.target, error: null, result: null, exchangeWarning: null },
      };
    case "dryRunChanged":
      return setSlice(state, "dryRun", mergePatch(state.dryRun, action.patch));
    case "dryRunInputChanged":
      return { ...state, dryRun: { ...state.dryRun, input: { ...state.dryRun.input, ...action.patch } } };
    case "exchangeLoadStarted":
      return { ...state, dryRun: { ...state.dryRun, loadingExchange: true, error: null, exchangeWarning: null } };
    case "exchangeLoaded":
      return {
        ...state,
        dryRun: {
          ...state.dryRun,
          input: action.input,
          // No warning leaves whatever is there (cleared when the load started).
          exchangeWarning: action.warning ?? state.dryRun.exchangeWarning,
        },
      };
    case "exchangeLoadFailed":
      return { ...state, dryRun: { ...state.dryRun, error: action.error } };
    case "exchangeLoadFinished":
      return { ...state, dryRun: { ...state.dryRun, loadingExchange: false } };
    case "dryRunStarted":
      return { ...state, dryRun: { ...state.dryRun, running: true, error: null, result: null } };
    case "dryRunSucceeded":
      return { ...state, dryRun: { ...state.dryRun, result: action.result } };
    case "dryRunFailed":
      return { ...state, dryRun: { ...state.dryRun, error: action.error } };
    case "dryRunFinished":
      return { ...state, dryRun: { ...state.dryRun, running: false } };
  }
}
