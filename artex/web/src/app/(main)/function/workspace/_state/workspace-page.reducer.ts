import type { WorkspaceEntry, WorkspaceFile } from "@/lib/types";

/** Whether the sheet shows the file's preview or the text editor. */
export type WorkspaceEditorMode = "preview" | "edit";

/** Each write owns one snapshot, even if a reopened file has identical contents. */
type SaveSnapshot = Readonly<{ content: string }>;

/** File open in the view / edit sheet. */
export type WorkspaceEditor = {
  file: WorkspaceFile;
  content: string;
  dirty: boolean;
  /** A file opens in preview; the preview shows unsaved edits too. */
  mode: WorkspaceEditorMode;
  saving: SaveSnapshot | null;
};

/** "New folder" dialog. */
export type WorkspaceMkdir = {
  open: boolean;
  name: string;
};

type PendingDirectory = { status: "loading" };
type Directory =
  | PendingDirectory
  | { status: "ready"; entries: WorkspaceEntry[] }
  | { status: "failed"; error: string };

export type WorkspacePageState = {
  /** Requested URL path, which can differ from the server's normalized path. */
  path: string;
  directory: Directory;
  editor: WorkspaceEditor | null;
  mkdir: WorkspaceMkdir;
};

export type WorkspacePageAction =
  | { type: "refreshDirectory"; path: string }
  | { type: "pathChanged"; path: string }
  | { type: "directoryLoaded"; request: PendingDirectory; entries: WorkspaceEntry[] }
  | { type: "directoryFailed"; request: PendingDirectory; error: string }
  | { type: "fileOpened"; file: WorkspaceFile }
  | { type: "editorClosed" }
  | { type: "editorModeChanged"; mode: WorkspaceEditorMode }
  | { type: "editorContentChanged"; content: string }
  | { type: "saveStarted" | "saveSucceeded" | "saveFailed"; snapshot: SaveSnapshot }
  | { type: "mkdirOpenChanged"; open: boolean }
  | { type: "mkdirNameChanged"; name: string }
  | { type: "directoryCreated"; mkdir: WorkspaceMkdir };

export const initialWorkspacePageState: WorkspacePageState = {
  path: "",
  directory: { status: "loading" },
  editor: null,
  mkdir: { open: false, name: "" },
};

function withEditor(
  state: WorkspacePageState,
  patch: (editor: WorkspaceEditor) => WorkspaceEditor,
): WorkspacePageState {
  if (!state.editor) return state;
  return { ...state, editor: patch(state.editor) };
}

export function workspacePageReducer(state: WorkspacePageState, action: WorkspacePageAction): WorkspacePageState {
  switch (action.type) {
    case "refreshDirectory":
      if (action.path !== state.path) return state;
      return { ...state, directory: { status: "loading" } };
    case "pathChanged":
      if (action.path === state.path) return state;
      return {
        ...state,
        path: action.path,
        directory: { status: "loading" },
        mkdir: initialWorkspacePageState.mkdir,
      };
    case "directoryLoaded":
      if (action.request !== state.directory) return state;
      return { ...state, directory: { status: "ready", entries: action.entries } };
    case "directoryFailed":
      if (action.request !== state.directory) return state;
      return { ...state, directory: { status: "failed", error: action.error } };
    case "fileOpened":
      return {
        ...state,
        editor: { file: action.file, content: action.file.content ?? "", dirty: false, saving: null, mode: "preview" },
      };
    case "editorClosed":
      if (state.editor?.saving) return state;
      return { ...state, editor: null };
    case "editorModeChanged":
      return withEditor(state, (e) => ({ ...e, mode: action.mode }));
    case "editorContentChanged":
      return withEditor(state, (e) => ({
        ...e,
        content: action.content,
        dirty: action.content !== (e.file.content ?? ""),
      }));
    case "saveStarted":
      return withEditor(state, (e) => ({ ...e, saving: action.snapshot }));
    case "saveSucceeded": {
      if (state.editor?.saving !== action.snapshot) return state;
      const { content } = action.snapshot;
      return withEditor(state, (e) => ({
        ...e,
        file: { ...e.file, content, size: new TextEncoder().encode(content).length },
        dirty: e.content !== content,
        saving: null,
      }));
    }
    case "saveFailed":
      if (state.editor?.saving !== action.snapshot) return state;
      return withEditor(state, (e) => ({ ...e, saving: null }));
    case "mkdirOpenChanged":
      return { ...state, mkdir: { ...state.mkdir, open: action.open } };
    case "mkdirNameChanged":
      return { ...state, mkdir: { ...state.mkdir, name: action.name } };
    case "directoryCreated":
      if (action.mkdir !== state.mkdir) return state;
      return { ...state, mkdir: { open: false, name: "" } };
  }
}
