import type { TemplateSeed } from "@/components/_state/task-template-manager.reducer";
import { createList, isListAction, type ListAction, type ListState, listReducer } from "@/lib/reducers/list";
import { setSlice } from "@/lib/reducers/slice";
import type { AssetInterceptRuleInput, TaskTemplate } from "@/lib/types";

export type TemplatePicker = {
  inputValue: string;
  pending: TaskTemplate | null;
};

export type TemplateManagerDialog = {
  open: boolean;
  seed: TemplateSeed | null;
};

export type TaskTemplateControlsState = {
  templates: ListState<TaskTemplate>;
  picker: TemplatePicker;
  manager: TemplateManagerDialog;
};

export type TaskTemplateControlsAction =
  | ListAction<TaskTemplate>
  | { type: "inputValueChanged"; value: string }
  | { type: "confirmRequested"; template: TaskTemplate }
  | { type: "confirmClosed" }
  /** Confirmation dismissed: the combobox text returns to the selected template. */
  | { type: "confirmDismissed"; inputValue: string }
  | { type: "managerOpened"; seed: TemplateSeed | null }
  | { type: "managerOpenChanged"; open: boolean }
  /** Created or updated: moves the template to the top of the list. */
  | { type: "templateUpserted"; template: TaskTemplate }
  | { type: "templateRemoved"; id: number };

/** The new-task form fields applying a template replaces. */
export type TemplateApplyCurrent = {
  description: string;
  goal: string;
  categoryID?: number;
  interceptRules?: AssetInterceptRuleInput[];
};

/**
 * Field-by-field rule comparison, preserving list order. Serializing with
 * JSON.stringify would be property-order sensitive: the editor builds rules
 * with `enabled` last while the API returns saved rules with `enabled`
 * first, so equal rules could compare unequal.
 */
function interceptRulesEqual(
  current: AssetInterceptRuleInput[] | undefined,
  saved: AssetInterceptRuleInput[] | undefined,
): boolean {
  const a = current ?? [];
  const b = saved ?? [];
  if (a.length !== b.length) return false;
  return a.every((rule, i) => {
    const other = b[i];
    return (
      rule.action === other.action &&
      rule.kind === other.kind &&
      rule.pattern === other.pattern &&
      rule.note === other.note &&
      rule.enabled === other.enabled
    );
  });
}

/**
 * Whether applying `template` would overwrite something the operator already
 * entered, so the picker must ask first. Category and task-level rules count
 * alongside description and goal: built-in templates are seeded without
 * rules, so applying one whose saved rule list is still empty over entered
 * allow/block rules would silently drop those restrictions if only the text
 * fields were checked.
 */
export function templateApplyNeedsConfirm(current: TemplateApplyCurrent, template: TaskTemplate): boolean {
  const hasContent =
    current.description.trim() !== "" ||
    current.goal.trim() !== "" ||
    current.categoryID != null ||
    (current.interceptRules !== undefined && current.interceptRules.length > 0);
  if (!hasContent) return false;
  return (
    current.description !== template.description ||
    current.goal !== template.goal ||
    (current.categoryID ?? null) !== (template.category_id ?? null) ||
    !interceptRulesEqual(current.interceptRules, template.intercept_rules)
  );
}

export const initialTaskTemplateControlsState: TaskTemplateControlsState = {
  templates: { ...createList<TaskTemplate>(), loading: true },
  picker: { inputValue: "", pending: null },
  manager: { open: false, seed: null },
};

function withItems(state: TaskTemplateControlsState, items: TaskTemplate[]): TaskTemplateControlsState {
  return { ...state, templates: { ...state.templates, items, total: items.length } };
}

export function taskTemplateControlsReducer(
  state: TaskTemplateControlsState,
  action: TaskTemplateControlsAction,
): TaskTemplateControlsState {
  if (isListAction<TaskTemplate>(action)) return setSlice(state, "templates", listReducer(state.templates, action));
  switch (action.type) {
    case "inputValueChanged":
      if (action.value === state.picker.inputValue) return state;
      return { ...state, picker: { ...state.picker, inputValue: action.value } };
    case "confirmRequested":
      return { ...state, picker: { ...state.picker, pending: action.template } };
    case "confirmClosed":
      if (state.picker.pending === null) return state;
      return { ...state, picker: { ...state.picker, pending: null } };
    case "confirmDismissed":
      return { ...state, picker: { pending: null, inputValue: action.inputValue } };
    case "managerOpened":
      return { ...state, manager: { open: true, seed: action.seed } };
    case "managerOpenChanged":
      if (action.open === state.manager.open) return state;
      return { ...state, manager: { ...state.manager, open: action.open } };
    case "templateUpserted":
      return withItems(state, [
        action.template,
        ...state.templates.items.filter((item) => item.id !== action.template.id),
      ]);
    case "templateRemoved":
      return withItems(
        state,
        state.templates.items.filter((template) => template.id !== action.id),
      );
  }
}
