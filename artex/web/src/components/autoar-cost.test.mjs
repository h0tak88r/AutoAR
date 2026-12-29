import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { HuntCostText } = await import("@/components/autoar-cost");
const show = (usd, plan_calls = 0, unpriced_calls = 0) =>
  renderToStaticMarkup(createElement(HuntCostText, { cost: { usd, plan_calls, unpriced_calls } }));
const text = (html) => html.match(/^<[^>]*>([^<]*)<\/\w+>$/)?.[1]; // the words of its one element

test("the cost of a hunt is in dollars, and says what is not in it", () => {
  assert.equal(text(show(50.968)), "$50.97");
  assert.equal(text(show(0.004)), "&lt;$0.01");
  assert.equal(text(show(0)), "$0.00"); // free models only
  assert.equal(text(show(0, 12)), "Claude plan");
  assert.equal(text(show(0, 0, 3)), "?");
  assert.equal(text(renderToStaticMarkup(createElement(HuntCostText, {}))), "—");
  assert.match(show(1.5, 12, 3), /12 calls ran on the Claude plan.* 3 calls are not counted/);
  assert.doesNotMatch(show(1.5), /Claude plan|not counted/);
});
