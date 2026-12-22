import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SRC_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src");

const BANNED_UTILITIES = [
  ["physical margin/padding", /^(ml|mr|pl|pr)-/],
  ["physical text alignment", /^text-(left|right)$/],
  ["physical border side", /^border-[lr](?:-|$)/],
  ["physical corner radius", /^rounded-(?:[lr]|[tb][lr])(?:-|$)/],
  ["physical inset", /^(left|right)-/],
];

const TOKEN = /[^\s"'`{}()]+/g;

// Radix sheet and drawer variants name a physical edge: the panel moves to that
// edge and its slide animation or vaul drag follows the same edge. Their
// placement, border, and rounding utilities stay physical by design (sheet.tsx,
// drawer.tsx).
const PHYSICAL_SIDE_VARIANTS = [
  "data-[side=left]:",
  "data-[side=right]:",
  "data-[vaul-drawer-direction=left]:",
  "data-[vaul-drawer-direction=right]:",
];

// Only placement, border side, and corner rounding under those edge variants
// stay physical. Spacing, alignment, and other directional utilities under the
// same variant must use logical utilities.
const PHYSICAL_SIDE_GEOMETRY = [/^(left|right)-0$/, /^border-[lr](?:-|$)/, /^rounded-(?:[lr]|[tb][lr])(?:-|$)/];

function stripComments(source) {
  let inBlock = false;
  return source.split(/\r?\n/).map((raw) => {
    let line = raw;
    if (inBlock) {
      const end = line.indexOf("*/");
      if (end === -1) return "";
      line = line.slice(end + 2);
      inBlock = false;
    }
    let out = "";
    let quote = "";
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (quote) {
        out += ch;
        if (ch === "\\") out += line[++i] ?? "";
        else if (ch === quote) quote = "";
        continue;
      }
      if (ch === '"' || ch === "'" || ch === "`") {
        quote = ch;
        out += ch;
        continue;
      }
      if (ch === "/" && line[i + 1] === "/") break;
      if (ch === "/" && line[i + 1] === "*") {
        const end = line.indexOf("*/", i + 2);
        if (end === -1) {
          inBlock = true;
          break;
        }
        i = end + 1;
        continue;
      }
      out += ch;
    }
    return out;
  });
}

function utilityBase(token) {
  let depth = 0;
  let start = 0;
  for (let i = 0; i < token.length; i++) {
    const ch = token[i];
    if (ch === "[" || ch === "(") depth++;
    else if (ch === "]" || ch === ")") depth = Math.max(0, depth - 1);
    else if (ch === ":" && depth === 0) start = i + 1;
  }
  // Strip a leading negative/important marker and a trailing important marker or
  // CSS statement terminator, without touching punctuation inside arbitrary values.
  return token
    .slice(start)
    .replace(/^[!-]+/, "")
    .replace(/[;!]+$/, "");
}

function scanSource(source, relPath) {
  const violations = [];
  stripComments(source).forEach((line, index) => {
    for (const token of line.match(TOKEN) ?? []) {
      const base = utilityBase(token);
      const hit = BANNED_UTILITIES.find(([, pattern]) => pattern.test(base));
      if (!hit) continue;
      if (
        PHYSICAL_SIDE_VARIANTS.some((variant) => token.includes(variant)) &&
        PHYSICAL_SIDE_GEOMETRY.some((pattern) => pattern.test(base))
      ) {
        continue;
      }
      // Geometry exceptions: left-1/2 with -translate-x-1/2 centers in both
      // directions, and the horizontal resizable handle keeps physical left-0
      // only on its aria-[orientation=horizontal] pseudo-element to match
      // after:left-1/2. A bare left-0 on the same line is still a violation.
      if (base === "left-1/2" && line.includes("-translate-x-1/2")) continue;
      if (token === "aria-[orientation=horizontal]:after:left-0") continue;
      violations.push(`${relPath}:${index + 1}: ${token} (${hit[0]})`);
    }
  });
  return violations;
}

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return walk(full);
    return /\.(ts|tsx|css)$/.test(entry.name) ? [full] : [];
  });
}

test("web source uses logical directional utilities", () => {
  const files = walk(SRC_ROOT);
  assert.ok(files.length > 100, `expected to scan the web source, found ${files.length} files`);
  const violations = files.flatMap((file) => {
    const rel = path.relative(SRC_ROOT, file).split(path.sep).join("/");
    return scanSource(fs.readFileSync(file, "utf8"), rel);
  });
  assert.deepEqual(violations, [], `physical directional utilities found:\n${violations.join("\n")}`);
});

test("logical utility scanner catches variants and ignores safe uses", () => {
  const bad = [
    'className="flex ml-2"',
    'className="hover:-mr-1"',
    'className="text-right md:text-left"',
    'className="border-l-2 rounded-r-lg"',
    'className="rtl:right-4"',
    'className="rounded-tl-lg rounded-tr-sm rounded-bl-none rounded-br-2xl"',
    'className="text-right! border-l! rounded-l! left-0!"',
    'className="@apply ml-2;"',
    'className="data-[side=left]:ml-4"',
    'className="data-[side=right]:text-left"',
    'className="left-0 after:left-1/2 after:-translate-x-1/2"',
  ].join("\n");
  const found = scanSource(bad, "fixture.tsx");
  assert.equal(found.length, 19, found.join("\n"));

  const safe = [
    "// right-hand panel comment",
    "/* left-side note */",
    'const side = "right";',
    'className="slide-in-from-right-52 left-1/2 -translate-x-1/2"',
    'className="border-s-2 rounded-e-lg rounded-ss-lg rounded-se-lg text-start ms-2 pe-4"',
    'className="text-end! border-s! rounded-s! ps-1 pe-1"',
    'className="data-[side=left]:left-0 data-[side=left]:border-r data-[side=right]:right-0 data-[side=right]:border-l"',
    'className="data-[vaul-drawer-direction=left]:left-0 data-[vaul-drawer-direction=left]:rounded-r-xl data-[vaul-drawer-direction=right]:right-0 data-[vaul-drawer-direction=right]:border-l"',
    'className="after:left-1/2 after:-translate-x-1/2 aria-[orientation=horizontal]:after:left-0"',
    'className="@apply ms-2;"',
  ].join("\n");
  assert.deepEqual(scanSource(safe, "fixture.tsx"), []);
});
