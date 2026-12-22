import type { AssetInterceptKind, AssetInterceptRule } from "@/lib/types";

export type RuleForm = {
  enabled: boolean;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
};

export const defaultForm = (): RuleForm => ({ enabled: true, kind: "fuzzy_domain", pattern: "", note: "" });

export type RuleEditor = {
  open: boolean;
  /** Rule being edited; null = creating a new one. */
  editing: AssetInterceptRule | null;
  form: RuleForm;
};

export type AssetInterceptPageState = {
  editor: RuleEditor;
};

export type AssetInterceptPageAction =
  | { type: "newRuleOpened" }
  | { type: "editRuleOpened"; rule: AssetInterceptRule }
  | { type: "editorOpenChanged"; open: boolean }
  | { type: "formFieldChanged"; patch: Partial<RuleForm> };

export const initialAssetInterceptPageState: AssetInterceptPageState = {
  editor: { open: false, editing: null, form: defaultForm() },
};

export function assetInterceptPageReducer(
  state: AssetInterceptPageState,
  action: AssetInterceptPageAction,
): AssetInterceptPageState {
  switch (action.type) {
    case "newRuleOpened":
      return { ...state, editor: { open: true, editing: null, form: defaultForm() } };
    case "editRuleOpened": {
      const { enabled, kind, pattern, note } = action.rule;
      return { ...state, editor: { open: true, editing: action.rule, form: { enabled, kind, pattern, note } } };
    }
    case "editorOpenChanged":
      if (action.open === state.editor.open) return state;
      return { ...state, editor: { ...state.editor, open: action.open } };
    case "formFieldChanged":
      return { ...state, editor: { ...state.editor, form: { ...state.editor.form, ...action.patch } } };
  }
}
