import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { AgentsStrip } = await import("@/app/(main)/function/tasks/detail/_components/agents-strip");

const strip = (props) =>
  renderToStaticMarkup(createElement(AgentsStrip, { taskStatus: "running", stuck: false, ...props }));

test("a lost connection shows also while nobody is at work", () => {
  const html = strip({ answer: { status: "running", agents: [] }, stale: true });
  assert.match(html, /between two rounds/);
  assert.match(html, /No connection\. This is the last known state\./);
});

test("a first answer that never comes is not called loading", () => {
  assert.match(strip({ answer: undefined, stale: false }), /Loading…/);
  const html = strip({ answer: undefined, stale: true });
  assert.doesNotMatch(html, /Loading…/);
  assert.match(html, /Failed to load/);
});
