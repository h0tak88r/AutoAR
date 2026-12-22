import { parseTheme, subscribeToTheme, THEME_STORAGE_KEY } from "./theme.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

test("parseTheme reads a saved value like AutoAR", () => {
  assert.equal(parseTheme(null), "light");
  assert.equal(parseTheme(""), "light");
  assert.equal(parseTheme("light"), "light");
  assert.equal(parseTheme("midnight"), "midnight");
  assert.equal(parseTheme("graphite"), "graphite");
  assert.equal(parseTheme("something-new"), "graphite");
});

test("subscribeToTheme follows storage and messages of this origin only", () => {
  const listeners = {};
  globalThis.window = {
    location: { origin: "https://autoar.test" },
    addEventListener: (type, fn) => {
      listeners[type] = fn;
    },
    removeEventListener: (type) => {
      delete listeners[type];
    },
  };
  const seen = [];
  const stop = subscribeToTheme((theme) => seen.push(theme));
  listeners.storage({ key: THEME_STORAGE_KEY, newValue: "midnight" });
  listeners.storage({ key: "other", newValue: "light" });
  listeners.message({ origin: "https://autoar.test", data: { type: "autoar-theme", theme: "graphite" } });
  listeners.message({ origin: "https://evil.example", data: { type: "autoar-theme", theme: "light" } });
  listeners.message({ origin: "https://autoar.test", data: { type: "autoar-theme" } });
  listeners.message({ origin: "https://autoar.test", data: null });
  assert.deepEqual(seen, ["midnight", "graphite"]);
  stop();
  assert.deepEqual(listeners, {});
  delete globalThis.window;
});

// The boot script repeats parseTheme() as inline code that runs before the bundle.
test("the boot script applies the same theme before the first paint", async () => {
  const { ThemeBootScript } = await import("@/scripts/theme-boot");
  const code = ThemeBootScript().props.dangerouslySetInnerHTML.__html;
  for (const saved of [null, "light", "graphite", "midnight", "unknown"]) {
    const attributes = {};
    const root = {
      style: {},
      setAttribute: (name, value) => {
        attributes[name] = value;
      },
      classList: {
        toggle: (name, on) => {
          attributes[name] = on;
        },
      },
    };
    const window = { localStorage: { getItem: (key) => (key === THEME_STORAGE_KEY ? saved : null) } };
    vm.runInNewContext(code, { window, document: { documentElement: root, cookie: "" }, console });
    const theme = parseTheme(saved);
    assert.equal(attributes["data-theme"], theme);
    assert.equal(attributes.dark, theme !== "light");
    assert.equal(root.style.colorScheme, theme === "light" ? "light" : "dark");
  }
});

// Both sides are maintained by hand, so a colour changed in AutoAR must fail here.
test("the main colours are AutoAR's", () => {
  const css = (file) => readFileSync(new URL(file, import.meta.url), "utf8");
  const block = (text, selector) => {
    const start = text.indexOf(`${selector} {`);
    assert.notEqual(start, -1, selector);
    const vars = {};
    for (const [, name, value] of text.slice(start, text.indexOf("}", start)).matchAll(/(--[\w-]+):\s*([^;]+);/g)) {
      vars[name] = value.replace(/\b0\.(\d)0\b/g, "0.$1").trim();
    }
    return vars;
  };
  let theme;
  let styles;
  try {
    theme = css("../../../../../internal/api/ui/theme.css");
    styles = css("../../../../../internal/api/ui/styles.css");
  } catch {
    return; // built outside the AutoAR repository, for example in the engine's image
  }
  const ours = css("../../app/globals.css");
  const pairs = {
    "--background": "--bg-base",
    "--card": "--bg-card",
    "--foreground": "--text-primary",
    "--primary": "--accent-primary",
    "--primary-foreground": "--on-accent",
    "--border": "--border",
  };
  for (const [name, mine, theirs] of [
    ["light", block(ours, ":root"), block(theme, 'html[data-theme="light"]')],
    ["graphite", block(ours, ".dark"), block(styles, ":root")],
    ["midnight", block(ours, '.dark[data-theme="midnight"]'), block(theme, 'html[data-theme="midnight"]')],
  ]) {
    for (const [variable, source] of Object.entries(pairs)) {
      assert.equal(mine[variable], theirs[source].split("/*")[0].trim(), `${name} ${variable}`);
    }
  }
});
