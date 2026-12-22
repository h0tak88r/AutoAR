import { type SelectionAction, selectionReducer } from "@/lib/reducers/selection";
import { mergePatch, setSlice } from "@/lib/reducers/slice";

/** A skill (detail panel, `path: null`) or one of its files (editor). */
export type Selected = { skill: string; path: null } | { skill: string; path: string };

export type Creating = {
  skill: string;
  inDir: string;
  kind: "file" | "dir";
} | null;

export type PendingDelete =
  | { kind: "skill"; skill: string }
  | { kind: "file"; skill: string; path: string }
  | { kind: "dir"; skill: string; path: string }
  | null;

export type SkillFileEditor = {
  content: string;
  dirty: boolean;
};

export type InlineCreate = {
  creating: Creating;
  name: string;
};

export type NewSkillForm = {
  name: string;
  desc: string;
  license: string;
  compat: string;
  inst: string;
  mcps: string[];
  /** Agent ids granted visibility once the skill is created. */
  visibility: string[];
};

export type NewSkillDialog = {
  open: boolean;
  form: NewSkillForm;
};

export type SkillsPageState = {
  /** Expanded tree nodes: skill names and `${skill}:${dirPath}` keys. */
  expanded: Set<string>;
  selected: Selected | null;
  editor: SkillFileEditor;
  inlineCreate: InlineCreate;
  newSkill: NewSkillDialog;
  /** MCPs linked to the selected skill (optimistic, rolled back on error). */
  detailMcps: string[];
  pendingDelete: PendingDelete;
};

export type SkillsPageAction =
  | { type: "nodeToggled"; key: string }
  /** Expands a skill and every folder along `dirPath`. */
  | { type: "pathExpanded"; skill: string; dirPath: string }
  /** Always stores a new object, so selecting the same file again reloads it. */
  | { type: "selected"; selected: Selected | null }
  | { type: "skillDeleted"; skill: string }
  | { type: "pathDeleted"; skill: string; path: string }
  | { type: "fileCleared" }
  | { type: "fileLoaded"; content: string }
  | { type: "fileEdited"; content: string }
  | { type: "fileSaved" }
  | { type: "inlineCreateStarted"; skill: string; inDir: string; kind: "file" | "dir" }
  | { type: "inlineCreateNameChanged"; name: string }
  | { type: "inlineCreateEnded" }
  | { type: "newSkillOpenChanged"; open: boolean }
  | { type: "newSkillFieldChanged"; patch: Partial<NewSkillForm> }
  | { type: "newSkillMcpToggled"; name: string; on: boolean }
  | { type: "newSkillAgentToggled"; id: string; on: boolean }
  | { type: "newSkillCreated" }
  | { type: "detailMcpsSet"; mcps: string[] }
  | { type: "pendingDeleteChanged"; pendingDelete: PendingDelete };

const EMPTY_NEW_SKILL_FORM: NewSkillForm = {
  name: "",
  desc: "",
  license: "",
  compat: "",
  inst: "",
  mcps: [],
  visibility: [],
};

export const initialSkillsPageState: SkillsPageState = {
  expanded: new Set(),
  selected: null,
  editor: { content: "", dirty: false },
  inlineCreate: { creating: null, name: "" },
  newSkill: { open: false, form: EMPTY_NEW_SKILL_FORM },
  detailMcps: [],
  pendingDelete: null,
};

function setEditor(state: SkillsPageState, patch: Partial<SkillFileEditor>): SkillsPageState {
  return setSlice(state, "editor", mergePatch(state.editor, patch));
}

function setNewSkillForm(state: SkillsPageState, patch: Partial<NewSkillForm>): SkillsPageState {
  const form = mergePatch(state.newSkill.form, patch);
  return form === state.newSkill.form ? state : { ...state, newSkill: { ...state.newSkill, form } };
}

function toggleIn<T>(list: T[], item: T, on: boolean): T[] {
  return on ? [...list, item] : list.filter((x) => x !== item);
}

function expandPath(expanded: Set<string>, skill: string, dirPath: string): Set<string> {
  const keys = [skill];
  if (dirPath) {
    let cur = "";
    for (const part of dirPath.split("/")) {
      cur = cur ? `${cur}/${part}` : part;
      keys.push(`${skill}:${cur}`);
    }
  }
  if (keys.every((k) => expanded.has(k))) return expanded;
  return new Set([...expanded, ...keys]);
}

export function skillsPageReducer(state: SkillsPageState, action: SkillsPageAction): SkillsPageState {
  switch (action.type) {
    case "nodeToggled": {
      const toggle: SelectionAction<string> = { type: "selection/toggled", id: action.key };
      return setSlice(state, "expanded", selectionReducer(state.expanded, toggle));
    }
    case "pathExpanded":
      return setSlice(state, "expanded", expandPath(state.expanded, action.skill, action.dirPath));
    case "selected":
      return { ...state, selected: action.selected };
    case "skillDeleted":
      return state.selected?.skill === action.skill ? { ...state, selected: null } : state;
    case "pathDeleted":
      return state.selected?.skill === action.skill && state.selected.path === action.path
        ? { ...state, selected: null }
        : state;
    case "fileCleared":
      return setEditor(state, { content: "", dirty: false });
    case "fileLoaded":
      return setEditor(state, { content: action.content, dirty: false });
    case "fileEdited":
      return setEditor(state, { content: action.content, dirty: true });
    case "fileSaved":
      return setEditor(state, { dirty: false });
    case "inlineCreateStarted": {
      const { skill, inDir, kind } = action;
      return {
        ...state,
        expanded: expandPath(state.expanded, skill, inDir),
        inlineCreate: { creating: { skill, inDir, kind }, name: "" },
      };
    }
    case "inlineCreateNameChanged":
      return setSlice(state, "inlineCreate", mergePatch(state.inlineCreate, { name: action.name }));
    case "inlineCreateEnded":
      return setSlice(state, "inlineCreate", mergePatch(state.inlineCreate, { creating: null, name: "" }));
    case "newSkillOpenChanged":
      return setSlice(state, "newSkill", mergePatch(state.newSkill, { open: action.open }));
    case "newSkillFieldChanged":
      return setNewSkillForm(state, action.patch);
    case "newSkillMcpToggled":
      return setNewSkillForm(state, { mcps: toggleIn(state.newSkill.form.mcps, action.name, action.on) });
    case "newSkillAgentToggled":
      return setNewSkillForm(state, { visibility: toggleIn(state.newSkill.form.visibility, action.id, action.on) });
    case "newSkillCreated":
      return { ...state, newSkill: { open: false, form: EMPTY_NEW_SKILL_FORM } };
    case "detailMcpsSet":
      return setSlice(state, "detailMcps", action.mcps);
    case "pendingDeleteChanged":
      return setSlice(state, "pendingDelete", action.pendingDelete);
  }
}
