import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { Progress } from "@/components/ui/progress";

import assert from "node:assert/strict";
import test from "node:test";

function renderProgress(props) {
  return renderToStaticMarkup(createElement(Progress, props));
}

test("zero and partial progress are determinate, and reaching the maximum completes the bar", () => {
  for (const value of [0, 42, 100]) {
    const html = renderProgress({ value });
    assert.ok(html.includes(`aria-valuenow="${value}"`));
    assert.ok(html.includes(`aria-valuetext="${value}%"`));
    assert.ok(html.includes(`data-state="${value === 100 ? "complete" : "loading"}"`));
  }
});

test("the indicator and accessible value use the same custom maximum", () => {
  const html = renderProgress({ value: 2, max: 8 });
  assert.match(html, /aria-valuemax="8"/);
  assert.match(html, /aria-valuenow="2"/);
  assert.match(html, /aria-valuetext="25%"/);
  assert.match(html, /translateX\(-75%\)/);
});

test("finite progress is clamped to the range for both the indicator and accessible label", () => {
  const over = renderProgress({ value: 125, max: 100 });
  assert.match(over, /aria-valuenow="100"/);
  assert.match(over, /aria-valuetext="100%"/);
  assert.match(over, /data-state="complete"/);
  assert.match(over, /translateX\(0%\)/);

  const under = renderProgress({ value: -1, max: 8 });
  assert.match(under, /aria-valuenow="0"/);
  assert.match(under, /aria-valuetext="0%"/);
  assert.match(under, /data-state="loading"/);
  assert.match(under, /translateX\(-100%\)/);

  const custom = renderProgress({ value: 12, max: 8, getValueLabel: (value, max) => `${value} of ${max}` });
  assert.match(custom, /aria-valuenow="8"/);
  assert.match(custom, /aria-valuetext="8 of 8"/);
  assert.match(custom, /translateX\(0%\)/);
});

test("extra ARIA attributes cannot override the progress range or invent a current value", () => {
  const props = { "aria-label": "Upload", "aria-valuemin": 1, "aria-valuemax": 50, "aria-valuenow": 25 };
  const html = renderProgress({ ...props, value: 12, max: 8 });
  assert.match(html, /aria-label="Upload"/);
  assert.match(html, /aria-valuemin="0"/);
  assert.match(html, /aria-valuemax="8"/);
  assert.match(html, /aria-valuenow="8"/);
  assert.match(html, /translateX\(0%\)/);
  assert.doesNotMatch(renderProgress({ ...props, value: null }), /aria-valuenow/);
});

test("invalid maxima fall back to 100 before calculating progress", () => {
  for (const max of [0, -1, NaN, Infinity, -Infinity]) {
    const html = renderProgress({ value: 25, max });
    assert.match(html, /aria-valuemax="100"/);
    assert.match(html, /aria-valuenow="25"/);
    assert.match(html, /aria-valuetext="25%"/);
    assert.match(html, /translateX\(-75%\)/);
  }
});

test("infinite value and maximum never announce NaN or draw an invalid transform", () => {
  const html = renderProgress({ value: Infinity, max: Infinity });
  assert.doesNotMatch(html, /NaN|Infinity|aria-valuenow|aria-valuetext/);
  assert.match(html, /aria-valuemax="100"/);
  assert.match(html, /data-state="indeterminate"/);
  assert.match(html, /translateX\(-100%\)/);
});

test("unknown and non-finite progress stay indeterminate without announcing zero", () => {
  for (const value of [null, undefined, NaN, Infinity, -Infinity]) {
    const html = renderProgress({ value });
    assert.match(html, /data-state="indeterminate"/);
    assert.doesNotMatch(html, /aria-valuenow|aria-valuetext/);
    assert.match(html, /translateX\(-100%\)/);
  }
});
