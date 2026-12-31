import { initialWorkspacePageState, workspacePageReducer } from "./workspace-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialWorkspacePageState) => actions.reduce(workspacePageReducer, state);

const file = { path: "tasks/3/report.md", size: 7, binary: false, content: "# Title" };

test("an opened file starts in preview with its content", () => {
  const s = reduce([{ type: "fileOpened", file }]);
  assert.deepEqual(s.editor, { file, content: "# Title", dirty: false, saving: null, mode: "preview" });
});

test("switching to edit and back keeps unsaved changes", () => {
  const s = reduce([
    { type: "fileOpened", file },
    { type: "editorModeChanged", mode: "edit" },
    { type: "editorContentChanged", content: "# New title" },
    { type: "editorModeChanged", mode: "preview" },
  ]);
  assert.equal(s.editor.mode, "preview");
  assert.equal(s.editor.content, "# New title");
  assert.equal(s.editor.dirty, true);
});

test("opening another file returns to preview", () => {
  const s = reduce([
    { type: "fileOpened", file },
    { type: "editorModeChanged", mode: "edit" },
    { type: "fileOpened", file: { ...file, path: "tasks/3/out.json", content: "{}" } },
  ]);
  assert.equal(s.editor.mode, "preview");
  assert.equal(s.editor.content, "{}");
});

test("a mode change with no open file does nothing", () => {
  const s = workspacePageReducer(initialWorkspacePageState, { type: "editorModeChanged", mode: "edit" });
  assert.equal(s, initialWorkspacePageState);
});

test("an image opened without content gets an empty editor buffer", () => {
  const s = reduce([{ type: "fileOpened", file: { path: "shot.png", size: 2048, binary: true } }]);
  assert.equal(s.editor.content, "");
  assert.equal(s.editor.mode, "preview");
});

const startSave = (snapshot) =>
  reduce([
    { type: "fileOpened", file },
    { type: "editorContentChanged", content: snapshot.content },
    { type: "saveStarted", snapshot },
  ]);

test("typing during a save leaves the newer draft dirty and updates the saved byte count", () => {
  const snapshot = { content: "café" };
  const s = reduce(
    [
      { type: "editorContentChanged", content: "café!" },
      { type: "saveSucceeded", snapshot },
    ],
    startSave(snapshot),
  );
  assert.equal(s.editor.file.content, "café");
  assert.equal(s.editor.file.size, 5);
  assert.equal(s.editor.content, "café!");
  assert.equal(s.editor.dirty, true);
  assert.equal(s.editor.saving, null);
  const undo = workspacePageReducer(s, { type: "editorContentChanged", content: snapshot.content });
  assert.equal(undo.editor.dirty, false);
});

test("undo during a save depends on whether the write actually succeeded", () => {
  const snapshot = { content: "change" };
  const undone = workspacePageReducer(startSave(snapshot), { type: "editorContentChanged", content: file.content });
  assert.equal(undone.editor.dirty, false);
  assert.equal(workspacePageReducer(undone, { type: "saveSucceeded", snapshot }).editor.dirty, true);
  const failed = workspacePageReducer(undone, { type: "saveFailed", snapshot });
  assert.equal(failed.editor.dirty, false);
  assert.equal(failed.editor.file.content, file.content);
  assert.equal(failed.editor.saving, null);
});

test("failed writes leave the draft available for a successful retry", () => {
  const snapshot = { content: "retry" };
  const failed = workspacePageReducer(startSave(snapshot), { type: "saveFailed", snapshot });
  assert.equal(failed.editor.content, snapshot.content);
  assert.equal(failed.editor.dirty, true);
  assert.equal(failed.editor.saving, null);
  const retry = { content: failed.editor.content };
  const saved = reduce(
    [
      { type: "saveStarted", snapshot: retry },
      { type: "saveSucceeded", snapshot: retry },
    ],
    failed,
  );
  assert.equal(saved.editor.dirty, false);
  assert.equal(saved.editor.saving, null);
});

test("late replies cannot finish a new save of the same text after reopening the file", () => {
  const snapshot = { content: "same" };
  const reopened = reduce(
    [
      { type: "editorClosed" },
      { type: "fileOpened", file },
      { type: "editorContentChanged", content: snapshot.content },
      { type: "saveStarted", snapshot: { ...snapshot } },
    ],
    startSave(snapshot),
  );
  assert.equal(workspacePageReducer(reopened, { type: "saveSucceeded", snapshot }), reopened);
  assert.equal(workspacePageReducer(reopened, { type: "saveFailed", snapshot }), reopened);
});

test("closing an editor while a save is active keeps the in-flight write attached", () => {
  const saving = startSave({ content: "new version" });
  assert.equal(workspacePageReducer(saving, { type: "editorClosed" }), saving);
});

test("navigating closes the new-folder dialog", () => {
  const open = reduce([
    { type: "mkdirOpenChanged", open: true },
    { type: "mkdirNameChanged", name: "draft" },
  ]);
  assert.equal(workspacePageReducer(open, { type: "pathChanged", path: "" }), open);
  const next = workspacePageReducer(open, { type: "pathChanged", path: "other" });
  assert.equal(next.path, "other");
  assert.deepEqual(next.mkdir, { open: false, name: "" });
});

test("a late create response keeps a new folder name being edited", () => {
  const a = reduce([
    { type: "mkdirOpenChanged", open: true },
    { type: "mkdirNameChanged", name: "first" },
  ]);
  const b = workspacePageReducer(a, { type: "mkdirNameChanged", name: "second" });
  assert.equal(workspacePageReducer(b, { type: "directoryCreated", mkdir: a.mkdir }), b);
  assert.equal(workspacePageReducer(b, { type: "directoryCreated", mkdir: b.mkdir }).mkdir.open, false);
});
