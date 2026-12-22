import { rebaseDraft } from "@/lib/reducers/draft";
import type { Tool } from "@/lib/types";

// ParamRow is one flattened schema.properties entry for editing.
// name/type/required are read-only (welded to the Go handler); description/default
// are editable. Non-scalar params (array/object) can't carry an editable default.
// parentKey is set for rows that live inside an array param's items.properties.
export type ParamRow = {
  name: string;
  type: string;
  required: boolean;
  description: string;
  defaultStr: string; // "" = no default declared
  scalar: boolean;
  parentKey?: string; // set when this is a sub-field of an array param's items
};

export type ToolEditorForm = {
  description: string;
  bound: string[];
  enabled: boolean;
  rows: ParamRow[];
};

export type ToolEditorState = {
  form: ToolEditorForm;
  /** Server values the form was last filled from; fields that differ are unsaved edits. */
  base: ToolEditorForm;
};

export type ToolEditorAction =
  | { type: "toolLoaded"; tool: Tool; rows: ParamRow[] }
  | { type: "formFieldChanged"; patch: Partial<Pick<ToolEditorForm, "description" | "enabled">> }
  | { type: "agentToggled"; agent: string }
  | { type: "rowChanged"; index: number; patch: Partial<ParamRow> };

function formOf(tool: Tool, rows: ParamRow[]): ToolEditorForm {
  return { description: tool.description, bound: tool.agents, enabled: tool.enabled, rows };
}

export function createToolEditorState(tool: Tool, rows: ParamRow[]): ToolEditorState {
  const form = formOf(tool, rows);
  return { form, base: form };
}

export function toolEditorReducer(state: ToolEditorState, action: ToolEditorAction): ToolEditorState {
  switch (action.type) {
    case "toolLoaded": {
      const base = formOf(action.tool, action.rows);
      return { form: rebaseDraft(state.form, state.base, base), base };
    }
    case "formFieldChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "agentToggled": {
      const { bound } = state.form;
      const next = bound.includes(action.agent) ? bound.filter((x) => x !== action.agent) : [...bound, action.agent];
      return { ...state, form: { ...state.form, bound: next } };
    }
    case "rowChanged": {
      const rows = state.form.rows.map((r, j) => (j === action.index ? { ...r, ...action.patch } : r));
      return { ...state, form: { ...state.form, rows } };
    }
  }
}
