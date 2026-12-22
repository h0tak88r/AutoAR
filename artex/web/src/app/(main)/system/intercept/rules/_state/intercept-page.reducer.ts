import { selectionReducer } from "@/lib/reducers/selection";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { InterceptAction, InterceptRule } from "@/lib/types";

export type RuleForm = {
  name: string;
  enabled: boolean;
  priority: number;
  match_target: "tool_name" | "tool_input";
  match_type: "string" | "regex" | "argv";
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
};

export const defaultForm = (): RuleForm => ({
  name: "",
  enabled: true,
  priority: 0,
  match_target: "tool_name",
  match_type: "string",
  pattern: "",
  action: "deny",
  message: "",
  timeout_enabled: true,
  timeout_seconds: 60,
  timeout_action: "deny",
});

export type RuleEditor = {
  open: boolean;
  /** Rule being edited; null = creating a new one. */
  editing: InterceptRule | null;
  form: RuleForm;
  /** true = JS cannot parse the pattern but it may be valid Go syntax. */
  regexWarn: boolean;
};

export type ScopeDialog = {
  open: boolean;
  enabledTools: Set<string>;
};

export type InterceptPageState = {
  editor: RuleEditor;
  scope: ScopeDialog;
};

export type InterceptPageAction =
  | { type: "newRuleOpened" }
  | { type: "editRuleOpened"; rule: InterceptRule }
  | { type: "editorChanged"; patch: Partial<Pick<RuleEditor, "open" | "regexWarn">> }
  | { type: "formFieldChanged"; patch: Partial<RuleForm> }
  | { type: "scopeOpenChanged"; open: boolean }
  | { type: "scopeLoaded"; enabledTools: string[] }
  | { type: "scopeToolChecked"; key: string; checked: boolean };

export const initialInterceptPageState: InterceptPageState = {
  editor: { open: false, editing: null, form: defaultForm(), regexWarn: false },
  scope: { open: false, enabledTools: new Set() },
};

function formFromRule(rule: InterceptRule): RuleForm {
  return {
    name: rule.name,
    enabled: rule.enabled,
    priority: rule.priority,
    match_target: rule.match_target,
    match_type: rule.match_type,
    pattern: rule.pattern,
    action: rule.action,
    message: rule.message,
    timeout_enabled: rule.timeout_enabled,
    timeout_seconds: rule.timeout_seconds,
    timeout_action: rule.timeout_action,
  };
}

export function interceptPageReducer(state: InterceptPageState, action: InterceptPageAction): InterceptPageState {
  switch (action.type) {
    case "newRuleOpened":
      return { ...state, editor: { ...state.editor, open: true, editing: null, form: defaultForm() } };
    case "editRuleOpened":
      return {
        ...state,
        editor: { ...state.editor, open: true, editing: action.rule, form: formFromRule(action.rule) },
      };
    case "editorChanged":
      return setSlice(state, "editor", mergePatch<RuleEditor>(state.editor, action.patch));
    case "formFieldChanged":
      return { ...state, editor: { ...state.editor, form: { ...state.editor.form, ...action.patch } } };
    case "scopeOpenChanged":
      if (action.open === state.scope.open) return state;
      return { ...state, scope: { ...state.scope, open: action.open } };
    case "scopeLoaded":
      return { ...state, scope: { ...state.scope, enabledTools: new Set(action.enabledTools) } };
    case "scopeToolChecked": {
      const enabledTools = selectionReducer(state.scope.enabledTools, {
        type: "selection/changed",
        ids: [action.key],
        selected: action.checked,
      });
      return enabledTools === state.scope.enabledTools ? state : { ...state, scope: { ...state.scope, enabledTools } };
    }
  }
}
