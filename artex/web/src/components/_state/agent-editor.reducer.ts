import { rebaseDraft } from "@/lib/reducers/draft";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { AgentDetail, PromptVersion } from "@/lib/types";

/** Editable fields; numbers stay strings while typed and are parsed on save. */
export type AgentEditorForm = {
  prompt: string;
  maxTurns: string;
  runSecs: string;
  /** "" = follow (unbound); otherwise a profile id string. */
  llmProfileId: string;
  webSearch: boolean;
  interactiveShell: boolean;
  wrapup: string;
  wrapupTurns: string;
  ttWrapup: string;
  ttTurns: string;
};

/** Version shown in the view dialog and version compared with the current one (null = closed). */
export type AgentEditorVersionDialogs = {
  viewing: PromptVersion | null;
  diffing: PromptVersion | null;
};

export type AgentEditorState = {
  agentId?: string;
  form: AgentEditorForm;
  /** Last values accepted from the server; a form field that differs from it is an unsaved edit. */
  base: AgentEditorForm;
  versionDialogs: AgentEditorVersionDialogs;
  preview: string;
};

export type AgentEditorAction =
  | { type: "agentLoaded"; detail: AgentDetail }
  | { type: "formFieldChanged"; patch: Partial<AgentEditorForm> }
  | { type: "variableInserted"; name: string }
  | { type: "previewRendered"; text: string }
  /** The server accepted (or reset) these submitted values; the next load may replace them. */
  | { type: "formSubmitted"; submitted: Partial<AgentEditorForm> }
  | { type: "versionDialogsChanged"; patch: Partial<AgentEditorVersionDialogs> }
  | { type: "viewedVersionCompared" }
  | { type: "viewedVersionLoaded" };

const emptyForm: AgentEditorForm = {
  prompt: "",
  maxTurns: "0",
  runSecs: "600",
  llmProfileId: "",
  webSearch: false,
  interactiveShell: false,
  wrapup: "",
  wrapupTurns: "0",
  ttWrapup: "",
  ttTurns: "0",
};

function formOf(d: AgentDetail): AgentEditorForm {
  // biome-ignore-start lint/suspicious/noUnnecessaryConditions: the backend may send null for nil slices/strings despite the type.
  return {
    prompt: d.prompt ?? "",
    maxTurns: String(d.agent?.max_turns ?? 0),
    runSecs: String(d.agent?.run_seconds ?? 600),
    llmProfileId: d.agent?.llm_profile_id != null ? String(d.agent.llm_profile_id) : "",
    webSearch: !!d.agent?.web_search,
    interactiveShell: !!d.agent?.interactive_shell,
    wrapup: d.wrapup_prompt ?? "",
    wrapupTurns: String(d.wrapup_max_turns ?? 0),
    ttWrapup: d.task_timeout_wrapup_prompt ?? "",
    ttTurns: String(d.task_timeout_wrapup_max_turns ?? 0),
  };
  // biome-ignore-end lint/suspicious/noUnnecessaryConditions: see above.
}

export function createAgentEditorState(detail?: AgentDetail): AgentEditorState {
  const form = detail ? formOf(detail) : emptyForm;
  return { agentId: detail?.agent.id, form, base: form, versionDialogs: { viewing: null, diffing: null }, preview: "" };
}

export function agentEditorReducer(state: AgentEditorState, action: AgentEditorAction): AgentEditorState {
  switch (action.type) {
    case "agentLoaded": {
      const agentId = action.detail.agent.id;
      if (state.agentId && agentId !== state.agentId) return createAgentEditorState(action.detail);
      const base = mergePatch(state.base, formOf(action.detail));
      const next = setSlice(setSlice(state, "form", rebaseDraft(state.form, state.base, base)), "base", base);
      return next.agentId === agentId ? next : { ...next, agentId };
    }
    case "formSubmitted":
      return setSlice(state, "base", mergePatch(state.base, action.submitted));
    case "formFieldChanged":
      return setSlice(state, "form", mergePatch(state.form, action.patch));
    case "variableInserted":
      return { ...state, form: { ...state.form, prompt: `${state.form.prompt}{{.${action.name}}}` } };
    case "previewRendered":
      return action.text === state.preview ? state : { ...state, preview: action.text };
    case "versionDialogsChanged":
      return setSlice(state, "versionDialogs", mergePatch(state.versionDialogs, action.patch));
    case "viewedVersionCompared": {
      const { viewing } = state.versionDialogs;
      if (!viewing) return state;
      return { ...state, versionDialogs: { viewing: null, diffing: viewing } };
    }
    case "viewedVersionLoaded": {
      const { viewing } = state.versionDialogs;
      if (!viewing) return state;
      return {
        ...state,
        form: { ...state.form, prompt: viewing.template_text },
        versionDialogs: { ...state.versionDialogs, viewing: null },
      };
    }
  }
}
