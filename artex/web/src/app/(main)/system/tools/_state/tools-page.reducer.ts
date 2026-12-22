import type { Tool } from "@/lib/types";

export type ToolsPageEditing = {
  selectedKey: string | null;
  customEdit: Tool | "new" | null;
};

export type ToolsPageState = {
  query: string;
  editing: ToolsPageEditing;
};

export type ToolsPageAction =
  | { type: "queryChanged"; query: string }
  | { type: "toolOpened"; tool: Tool }
  | { type: "customToolCreateStarted" }
  | { type: "toolEditorClosed" }
  | { type: "customEditorClosed" };

export const initialToolsPageState: ToolsPageState = {
  query: "",
  editing: { selectedKey: null, customEdit: null },
};

function setEditing(state: ToolsPageState, patch: Partial<ToolsPageEditing>): ToolsPageState {
  const editing = { ...state.editing, ...patch };
  if (editing.selectedKey === state.editing.selectedKey && editing.customEdit === state.editing.customEdit) {
    return state;
  }
  return { ...state, editing };
}

export function toolsPageReducer(state: ToolsPageState, action: ToolsPageAction): ToolsPageState {
  switch (action.type) {
    case "queryChanged":
      return action.query === state.query ? state : { ...state, query: action.query };
    case "toolOpened":
      return action.tool.system
        ? setEditing(state, { selectedKey: action.tool.key })
        : setEditing(state, { customEdit: action.tool });
    case "customToolCreateStarted":
      return setEditing(state, { customEdit: "new" });
    case "toolEditorClosed":
      return setEditing(state, { selectedKey: null });
    case "customEditorClosed":
      return setEditing(state, { customEdit: null });
  }
}
