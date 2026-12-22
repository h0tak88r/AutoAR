import { readThemeColors, readThemePreset } from "../src/scripts/theme-colors.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a dark rule before the light rule keeps each preset color in its own mode", () => {
  const css = `
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
    :root[data-theme-preset="ocean"] { --primary: #fff; }
  `;
  assert.deepEqual(readThemeColors(css, "ocean"), { light: "#fff", dark: "#111" });
});

test("a missing light color stays empty even with a comment and a later dark color", () => {
  const css = `
    :root[data-theme-preset="ocean"] { /* --primary: red; */ --primary-foreground: black; }
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
  `;
  assert.deepEqual(readThemeColors(css, "ocean"), { light: "", dark: "#111" });
});

test("a missing dark color cannot come from another rule or preset", () => {
  const css = `
    :root[data-theme-preset="ocean"] { --primary: #fff; }
    .dark:root[data-theme-preset="ocean"] { --background: black; }
    .swatch { --primary: red; }
    .dark:root[data-theme-preset="forest"] { --primary: green; }
  `;
  assert.deepEqual(readThemeColors(css, "ocean"), { light: "#fff", dark: "" });
});

test("print rules cannot override a top-level color or supply a missing one", () => {
  const css = `
    :root { --primary: #fff; }
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
    @media print {
      :root { --primary: black; }
      .dark { --primary: white; }
      :root[data-theme-preset="ocean"] { --primary: red; }
      .dark:root[data-theme-preset="ocean"] { --primary: green; }
    }
  `;
  assert.deepEqual(readThemeColors(css), { light: "#fff", dark: "" });
  assert.deepEqual(readThemeColors(css, "ocean"), { light: "", dark: "#111" });
});

test("the default colors come from the global :root and .dark rules", () => {
  const css = `
    :root { --primary: oklch(0.205 0 0); }
    .dark { --primary: oklch(0.922 0 0); }
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
  `;
  assert.deepEqual(readThemeColors(css), { light: "oklch(0.205 0 0)", dark: "oklch(0.922 0 0)" });
});

test("blank metadata fields fall back to the filename without consuming the next line", () => {
  const css = `
    /*
    label:
    value:
    */
    :root[data-theme-preset="ocean"] { --primary: #fff; }
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
  `;
  assert.deepEqual(readThemePreset(css, "ocean.css"), {
    label: "ocean",
    value: "ocean",
    primary: { light: "#fff", dark: "#111" },
  });
});

test("declarations and comments inside rules cannot supply preset metadata", () => {
  const css = `
    :root[data-theme-preset="forest"] {
      --chart-label: #123;
      --chart-value: #456;
      /* value: unrelated */
      --primary: #aca;
    }
    .dark:root[data-theme-preset="forest"] { --primary: #393; }
  `;
  assert.deepEqual(readThemePreset(css, "forest.css"), {
    label: "forest",
    value: "forest",
    primary: { light: "#aca", dark: "#393" },
  });
});

test("explicit comment metadata selects the preset independently of the filename", () => {
  const css = `
    /* label: Soft Pop */
    /* value: soft-pop */
    :root[data-theme-preset="soft-pop"] { --primary: #abc; }
    .dark:root[data-theme-preset="soft-pop"] { --primary: #def; }
  `;
  assert.deepEqual(readThemePreset(css, "different.css"), {
    label: "Soft Pop",
    value: "soft-pop",
    primary: { light: "#abc", dark: "#def" },
  });
});
