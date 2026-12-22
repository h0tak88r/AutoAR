import { mergePatch } from "@/lib/reducers/slice";
import type { AgentTrigger } from "@/lib/types";

export type TriggerForm = {
  onInterval: boolean;
  intervalSec: string;
  onFinding: boolean;
  onGoalMet: boolean;
  onTaskTimeout: boolean;
  onToolCall: boolean;
  onTaskCreate: boolean;
  intervalMsg: string;
  findingMsg: string;
  goalMsg: string;
  taskTimeoutMsg: string;
  toolCallMsg: string;
  taskCreateMsg: string;
  toolNames: string[];
};

export type TriggerEditor = {
  /** null = create mode; otherwise the id of the trigger being edited. */
  editingId: number | null;
  form: TriggerForm;
};

export type AgentTriggersTabState = {
  /** Typed max concurrency, saved on blur; null = show the policy's value. */
  maxParallelDraft: string | null;
  editor: TriggerEditor;
};

export type AgentTriggersTabAction =
  | { type: "maxParallelChanged"; draft: string | null }
  | { type: "formFieldChanged"; patch: Partial<TriggerForm> }
  | { type: "toolNameToggled"; key: string }
  | { type: "formReset" }
  | { type: "editStarted"; trigger: AgentTrigger };

export const emptyTriggerForm: TriggerForm = {
  onInterval: false,
  intervalSec: "60",
  onFinding: false,
  onGoalMet: false,
  onTaskTimeout: false,
  onToolCall: false,
  onTaskCreate: false,
  intervalMsg: "",
  findingMsg: "",
  goalMsg: "",
  taskTimeoutMsg: "",
  toolCallMsg: "",
  taskCreateMsg: "",
  toolNames: [],
};

export const initialAgentTriggersTabState: AgentTriggersTabState = {
  maxParallelDraft: null,
  editor: { editingId: null, form: emptyTriggerForm },
};

function formOf(trg: AgentTrigger): TriggerForm {
  return {
    onInterval: trg.interval_sec > 0,
    intervalSec: trg.interval_sec > 0 ? String(trg.interval_sec) : "60",
    onFinding: trg.on_finding,
    onGoalMet: trg.on_goal_met,
    onTaskTimeout: trg.on_task_timeout,
    onToolCall: trg.on_tool_call,
    onTaskCreate: trg.on_task_create,
    intervalMsg: trg.interval_message,
    findingMsg: trg.finding_message,
    goalMsg: trg.goal_message,
    taskTimeoutMsg: trg.task_timeout_message,
    toolCallMsg: trg.tool_call_message,
    taskCreateMsg: trg.task_create_message,
    // biome-ignore lint/suspicious/noUnnecessaryConditions: the backend may send null for a nil slice.
    toolNames: trg.tool_names ?? [],
  };
}

function setForm(state: AgentTriggersTabState, form: TriggerForm): AgentTriggersTabState {
  return form === state.editor.form ? state : { ...state, editor: { ...state.editor, form } };
}

export function agentTriggersTabReducer(
  state: AgentTriggersTabState,
  action: AgentTriggersTabAction,
): AgentTriggersTabState {
  switch (action.type) {
    case "maxParallelChanged":
      return action.draft === state.maxParallelDraft ? state : { ...state, maxParallelDraft: action.draft };
    case "formFieldChanged":
      return setForm(state, mergePatch(state.editor.form, action.patch));
    case "toolNameToggled": {
      const { toolNames } = state.editor.form;
      const next = toolNames.includes(action.key)
        ? toolNames.filter((k) => k !== action.key)
        : [...toolNames, action.key];
      return setForm(state, { ...state.editor.form, toolNames: next });
    }
    case "formReset":
      if (state.editor.editingId === null && state.editor.form === emptyTriggerForm) return state;
      return { ...state, editor: { editingId: null, form: emptyTriggerForm } };
    case "editStarted":
      return { ...state, editor: { editingId: action.trigger.id, form: formOf(action.trigger) } };
  }
}
