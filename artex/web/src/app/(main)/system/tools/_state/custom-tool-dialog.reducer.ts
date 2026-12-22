import { rebaseDraft } from "@/lib/reducers/draft";
import type { Tool } from "@/lib/types";

export type CustomToolKind = "shell" | "command" | "script" | "http";

export type ExecState = {
  command: string;
  code: string;
  method: string;
  url: string;
  headers: string;
  body: string;
  timeout_ms: string;
  proxy: string;
  use_recording_proxy: boolean;
};

export type CustomToolForm = {
  key: string;
  description: string;
  kind: CustomToolKind;
  ex: ExecState;
  schemaText: string;
  bound: string[];
  deferred: boolean;
  enabled: boolean;
};

export type CustomToolTestResult = { output: string; is_error: boolean };

export type CustomToolTest = {
  paramsText: string;
  result: CustomToolTestResult | null;
};

export type CustomToolDialogState = {
  form: CustomToolForm;
  /** Server values the form was last filled from; fields that differ are unsaved edits. */
  base: CustomToolForm;
  test: CustomToolTest;
};

export type CustomToolDialogAction =
  | { type: "editLoaded"; edit: Tool | "new" }
  /** The open tool was read again: unsaved edits stay, the rest is updated; what it runs and who may run it move as one unit. */
  | { type: "toolRefreshed"; tool: Tool }
  | { type: "formFieldChanged"; patch: Partial<Omit<CustomToolForm, "ex">> }
  | { type: "execFieldChanged"; patch: Partial<ExecState> }
  | { type: "agentToggled"; agent: string }
  | { type: "testChanged"; patch: Partial<CustomToolTest> };

const EMPTY_EXEC: ExecState = {
  command: "",
  code: "",
  method: "GET",
  url: "",
  headers: "",
  body: "",
  timeout_ms: "",
  proxy: "",
  use_recording_proxy: false,
};

const EMPTY_FORM: CustomToolForm = {
  key: "",
  description: "",
  kind: "shell",
  ex: EMPTY_EXEC,
  schemaText: "",
  bound: [],
  deferred: false,
  enabled: true,
};

export const initialCustomToolDialogState: CustomToolDialogState = {
  form: EMPTY_FORM,
  base: EMPTY_FORM,
  test: { paramsText: "", result: null },
};

function formFromTool(tool: Tool): CustomToolForm {
  const e = (tool.exec ?? {}) as Record<string, unknown>;
  return {
    key: tool.key,
    description: tool.description,
    kind: (tool.kind as CustomToolKind) ?? "shell",
    ex: {
      command: String(e.command ?? ""),
      code: String(e.code ?? ""),
      method: String(e.method ?? "GET"),
      url: String(e.url ?? ""),
      headers: e.headers ? JSON.stringify(e.headers, null, 2) : "",
      body: String(e.body ?? ""),
      timeout_ms: e.timeout_ms ? String(e.timeout_ms) : "",
      proxy: String(e.proxy ?? ""),
      use_recording_proxy: !!e.use_recording_proxy,
    },
    // biome-ignore lint/suspicious/noUnnecessaryConditions: older APIs may omit schema/agents despite the type.
    schemaText: tool.schema && Object.keys(tool.schema).length ? JSON.stringify(tool.schema, null, 2) : "",
    // biome-ignore lint/suspicious/noUnnecessaryConditions: see above.
    bound: tool.agents ?? [],
    deferred: !!tool.deferred,
    enabled: tool.enabled,
  };
}

function behaviorOf({ kind, ex, schemaText, bound, enabled }: CustomToolForm) {
  return { behavior: { kind, ex, schemaText, bound, enabled } };
}

export function customToolDialogReducer(
  state: CustomToolDialogState,
  action: CustomToolDialogAction,
): CustomToolDialogState {
  switch (action.type) {
    case "editLoaded": {
      const form = action.edit === "new" ? EMPTY_FORM : formFromTool(action.edit);
      return { ...state, form, base: form, test: { paramsText: "", result: null } };
    }
    case "toolRefreshed": {
      const base = formFromTool(action.tool);
      const { behavior } = rebaseDraft(behaviorOf(state.form), behaviorOf(state.base), behaviorOf(base));
      return { ...state, form: { ...rebaseDraft(state.form, state.base, base), ...behavior }, base };
    }
    case "formFieldChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "execFieldChanged":
      return { ...state, form: { ...state.form, ex: { ...state.form.ex, ...action.patch } } };
    case "agentToggled": {
      const { bound } = state.form;
      const next = bound.includes(action.agent) ? bound.filter((x) => x !== action.agent) : [...bound, action.agent];
      return { ...state, form: { ...state.form, bound: next } };
    }
    case "testChanged":
      return { ...state, test: { ...state.test, ...action.patch } };
  }
}
