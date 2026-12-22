// preventDismissUnlessOverlayClick: the onInteractOutside guard of SheetContent and DialogContent.
// No DOM here: a stub document records the capture-phase pointerdown listener and answers
// querySelector from a list of fake elements, matched by a small attribute-selector matcher.
import assert from "node:assert/strict";
import test from "node:test";

let elements = [];
let onPointerDown = null;
globalThis.document = {
  documentElement: {},
  addEventListener(type, fn, capture) {
    if (type === "pointerdown" && capture === true) onPointerDown = fn;
  },
  querySelector: (selector) => elements.find((el) => matchesAny(el, selector)) ?? null,
};

const { copyText, preventDismissUnlessOverlayClick } = await import("@/lib/utils");

// Supports exactly the selector forms the guard uses: [a], [a='v'] and :not([a='v']), compounded,
// joined by commas. Anything else throws, so a new selector form fails this test instead of silently not matching.
function matchesAny(attrs, selectorList) {
  return selectorList.split(",").some((raw) => {
    const compound = raw.trim();
    const parts = [...compound.matchAll(/(:not\()?\[([\w-]+)(?:='([^']*)')?\]\)?/g)];
    if (parts.map((m) => m[0]).join("") !== compound) throw new Error(`unsupported selector: ${compound}`);
    return parts.every(([, negated, name, value]) => {
      const has = value === undefined ? name in attrs : attrs[name] === value;
      return negated ? !has : has;
    });
  });
}

// Runs one outside interaction: the elements present at pointerdown, then the guard on a target
// that is either the sheet overlay or something else. Returns whether the guard blocked the close.
function blocked(present, { onOverlay = true, slot = "sheet-overlay" } = {}) {
  elements = present;
  onPointerDown();
  const target = { closest: (sel) => (onOverlay && sel === `[data-slot='${slot}']` ? {} : null) };
  let prevented = false;
  preventDismissUnlessOverlayClick(
    { detail: { originalEvent: { target } }, preventDefault: () => (prevented = true) },
    slot,
  );
  return prevented;
}

const sheetTrigger = {
  "aria-haspopup": "dialog",
  "aria-expanded": "true",
  "data-state": "open",
  "data-slot": "button",
};

test("overlay click with nothing open closes the sheet and the dialog", () => {
  assert.equal(blocked([]), false);
  assert.equal(blocked([], { slot: "dialog-overlay" }), false);
});

test("a click that is not on the overlay never closes", () => {
  assert.equal(blocked([], { onOverlay: false }), true);
});

test("overlay click with an open Radix Select only closes the Select", () => {
  assert.equal(blocked([{ "data-slot": "select-content", "data-state": "open" }]), true);
  assert.equal(blocked([{ role: "listbox", "data-state": "open" }]), true);
});

test("overlay click with an open Radix popper (Popover, DropdownMenu content) only closes it", () => {
  assert.equal(blocked([{ "data-radix-popper-content-wrapper": "" }]), true);
});

test("overlay click with an open Base UI Combobox only closes the Combobox", () => {
  assert.equal(blocked([{ "data-slot": "combobox-content", "data-open": "" }]), true);
  assert.equal(blocked([{ "data-slot": "combobox-content", "data-closed": "" }]), false);
});

test("an open menu trigger counts as an open popup", () => {
  assert.equal(blocked([{ "aria-haspopup": "menu", "aria-expanded": "true", "data-state": "open" }]), true);
});

test("the trigger of the open sheet/dialog does not block its own overlay close", () => {
  assert.equal(blocked([sheetTrigger]), false);
  assert.equal(blocked([sheetTrigger], { slot: "dialog-overlay" }), false);
});

test("an expanded Collapsible (sidebar group) does not block the overlay close", () => {
  assert.equal(blocked([{ "aria-expanded": "true", "data-state": "open", "data-slot": "collapsible-trigger" }]), false);
});

function clipboardFallback(t, outcome, text = "copied fixture") {
  const previousDocument = globalThis.document;
  const previousWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  const previousNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const nodes = [];
  const clipboard = {};
  const button = {
    isConnected: true,
    focus() {
      document.activeElement = this;
    },
  };
  let textarea;
  const body = {
    appendChild(node) {
      nodes.push(node);
    },
    removeChild(node) {
      nodes.splice(nodes.indexOf(node), 1);
      if (document.activeElement === node) document.activeElement = body;
    },
  };
  globalThis.document = {
    activeElement: button,
    body,
    createElement(tag) {
      assert.equal(tag, "textarea");
      textarea = {
        value: "",
        style: {},
        listeners: {},
        addEventListener(type, fn) {
          this.listeners[type] = fn;
        },
        focus() {
          document.activeElement = this;
        },
        select() {
          this.selected = true;
        },
        remove() {
          body.removeChild(this);
        },
      };
      return textarea;
    },
    execCommand(command) {
      assert.equal(command, "copy");
      assert.equal(textarea.value, text);
      assert.equal(textarea.selected, true);
      if (outcome instanceof Error) throw outcome;
      let prevented = false;
      textarea.listeners.copy?.({
        clipboardData: { setData: (type, data) => (clipboard[type] = data) },
        preventDefault: () => (prevented = true),
      });
      // Without a handler the browser copies the textarea value, which has only LF line endings.
      if (!prevented) clipboard["text/plain"] = textarea.value.replace(/\r\n?/g, "\n");
      return outcome;
    },
  };
  Object.defineProperty(globalThis, "window", { configurable: true, value: { isSecureContext: false } });
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: {} });
  t.after(() => {
    globalThis.document = previousDocument;
    for (const [key, descriptor] of [
      ["window", previousWindow],
      ["navigator", previousNavigator],
    ]) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  });
  return { nodes, button, clipboard };
}

for (const [name, outcome, expected] of [
  ["succeeds", true, true],
  ["returns false", false, false],
  ["throws", new Error("clipboard denied"), false],
]) {
  test(`clipboard fallback cleans up and restores keyboard focus when copy ${name}`, async (t) => {
    const fixture = clipboardFallback(t, outcome);
    assert.equal(await copyText("copied fixture"), expected);
    assert.deepEqual(fixture.nodes, [], "the temporary textarea must always be removed");
    assert.equal(document.activeElement, fixture.button, "keyboard focus returns to the caller");
  });
}

test("clipboard fallback keeps CRLF and CR line endings", async (t) => {
  const text = "GET / HTTP/1.1\r\nHost: example.test\r\rbody\n";
  const fixture = clipboardFallback(t, true, text);
  assert.equal(await copyText(text), true);
  assert.equal(fixture.clipboard["text/plain"], text);
});
