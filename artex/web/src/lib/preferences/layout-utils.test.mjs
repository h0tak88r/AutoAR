import { ThemeBootScript } from "../../scripts/theme-boot.tsx";
import { readPreferenceAttribute } from "./layout-utils.ts";
import { PREFERENCE_DEFAULTS } from "./preferences-config.ts";
import assert from "node:assert/strict";
import test from "node:test";
import { runInNewContext } from "node:vm";

test("a malformed font cookie does not discard other preferences at boot", () => {
  const attributes = new Map();
  const documentElement = {
    classList: { toggle: () => undefined },
    style: {},
    setAttribute: (name, value) => attributes.set(name, value),
  };
  runInNewContext(ThemeBootScript().props.dangerouslySetInnerHTML.__html, {
    document: { documentElement, cookie: "font=%; content_layout=%63entered" },
  });
  assert.equal(attributes.get("data-font"), PREFERENCE_DEFAULTS.font);
  assert.equal(attributes.get("data-content-layout"), "centered");
});

test("missing and retired presets restore the initial preference in the DOM and the store", () => {
  for (const raw of [null, "", "retired"]) {
    const attributes = new Map([["data-theme-preset", raw]]);
    const root = {
      getAttribute: (name) => attributes.get(name) ?? null,
      setAttribute: (name, value) => attributes.set(name, value),
    };
    const preset = readPreferenceAttribute(root, "data-theme-preset", ["default", "neon"], "neon");
    assert.equal(preset, "neon");
    assert.equal(attributes.get("data-theme-preset"), preset);
  }
});

test("valid persisted choices take precedence without rewriting the DOM", () => {
  const root = { getAttribute: () => "system", setAttribute: () => assert.fail("unexpected write") };
  assert.equal(readPreferenceAttribute(root, "data-theme-mode", ["light", "dark", "system"], "light"), "system");
});
