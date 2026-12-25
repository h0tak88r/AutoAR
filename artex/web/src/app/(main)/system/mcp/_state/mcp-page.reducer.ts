import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { MCPServer } from "@/lib/types";

export type Transport = "stdio" | "http" | "sse";
export type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
  timeoutSeconds: string;
  description: string;
  ask: boolean;
};
export const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
  timeoutSeconds: "",
  description: "",
  ask: false,
};

export type MCPEditorTab = "config" | "tools";

export type ServerEditor = {
  open: boolean;
  /** Server being edited; null = add mode. */
  editing: MCPServer | null;
  tab: MCPEditorTab;
  form: FormState;
};

export type MCPPageState = {
  editor: ServerEditor;
};

export type MCPPageAction =
  | { type: "newServerOpened" }
  | { type: "editServerOpened"; server: MCPServer; form: FormState }
  | { type: "editorChanged"; patch: Partial<Pick<ServerEditor, "open" | "tab">> }
  | { type: "formFieldChanged"; patch: Partial<FormState> };

export const initialMCPPageState: MCPPageState = {
  editor: { open: false, editing: null, tab: "config", form: emptyForm },
};

export function mcpPageReducer(state: MCPPageState, action: MCPPageAction): MCPPageState {
  switch (action.type) {
    case "newServerOpened":
      return { ...state, editor: { open: true, editing: null, tab: "config", form: emptyForm } };
    case "editServerOpened":
      return { ...state, editor: { open: true, editing: action.server, tab: "config", form: action.form } };
    case "editorChanged":
      return setSlice(state, "editor", mergePatch<ServerEditor>(state.editor, action.patch));
    case "formFieldChanged":
      return { ...state, editor: { ...state.editor, form: { ...state.editor.form, ...action.patch } } };
  }
}
