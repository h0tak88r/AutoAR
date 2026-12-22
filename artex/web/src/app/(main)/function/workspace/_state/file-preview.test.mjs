import {
  canHighlight,
  decodeTail,
  HIGHLIGHT_MAX_CHARS,
  HIGHLIGHT_MAX_LINES,
  workspaceImageType,
  workspacePreviewKind,
} from "./file-preview.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("workspacePreviewKind picks the view from the extension, case-insensitively", () => {
  assert.equal(workspacePreviewKind("tasks/3/shot.PNG"), "image");
  assert.equal(workspacePreviewKind("tasks/3/photo.jpeg"), "image");
  assert.equal(workspacePreviewKind("report.md"), "markdown");
  assert.equal(workspacePreviewKind("scan/ffuf.json"), "json");
  assert.equal(workspacePreviewKind("transcripts/run.jsonl"), "json");
  assert.equal(workspacePreviewKind("nmap/out.xml"), "markup");
  assert.equal(workspacePreviewKind("response.html"), "markup");
  assert.equal(workspacePreviewKind("exploit.py"), "text");
  assert.equal(workspacePreviewKind("worker.log"), "text");
});

test("workspacePreviewKind reads only the last path segment", () => {
  assert.equal(workspacePreviewKind("notes.md/README"), "text");
  assert.equal(workspacePreviewKind(".png"), "text");
  assert.equal(workspacePreviewKind("archive.tar.gz"), "text");
});

test("SVG is shown as markup source, never as an image", () => {
  assert.equal(workspacePreviewKind("logo.svg"), "markup");
  assert.equal(workspaceImageType("logo.svg"), null);
});

test("workspaceImageType returns a fixed MIME type and ignores inherited keys", () => {
  assert.equal(workspaceImageType("a/b.jpg"), "image/jpeg");
  assert.equal(workspaceImageType("a/b.webp"), "image/webp");
  assert.equal(workspaceImageType("a/b.txt"), null);
  assert.equal(workspaceImageType("a/b.constructor"), null);
  assert.equal(workspaceImageType("a/b.__proto__"), null);
});

test("canHighlight stops at the character and line limits", () => {
  assert.equal(canHighlight(""), true);
  assert.equal(canHighlight("x".repeat(HIGHLIGHT_MAX_CHARS)), true);
  assert.equal(canHighlight("x".repeat(HIGHLIGHT_MAX_CHARS + 1)), false);
  assert.equal(canHighlight("\n".repeat(HIGHLIGHT_MAX_LINES - 1)), true);
  assert.equal(canHighlight("\n".repeat(HIGHLIGHT_MAX_LINES)), false);
});

const utf8 = (s) => new TextEncoder().encode(s);

test("decodeTail drops the cut first line", () => {
  assert.equal(decodeTail(utf8("rt of a line\nline 2\nline 3\n")), "line 2\nline 3\n");
});

test("decodeTail keeps a single long line, minus a cut character", () => {
  const bytes = utf8("é tail");
  assert.equal(decodeTail(bytes.subarray(1)), " tail");
});

test("decodeTail treats NUL bytes and invalid UTF-8 as binary", () => {
  assert.equal(decodeTail(new Uint8Array([0x0a, 0x41, 0x00, 0x42])), null);
  assert.equal(decodeTail(new Uint8Array([0x0a, 0x41, 0xff, 0x42])), null);
});

test("decodeTail leaves out a character cut off at the end", () => {
  const bytes = utf8("x\nline é");
  assert.equal(decodeTail(bytes.subarray(0, bytes.length - 1)), "line ");
});
