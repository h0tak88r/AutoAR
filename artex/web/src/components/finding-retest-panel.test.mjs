import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { RetestWaits } from "@/components/finding-retest-panel";

import assert from "node:assert/strict";
import test from "node:test";

test("a retest that needs an approval names it and leads to the page that decides", () => {
  const html = renderToStaticMarkup(createElement(RetestWaits, { waitsFor: ["shop.acme.test:80", "the tool Bash"] }));
  assert.match(html, /Waits for your approval of shop\.acme\.test:80, the tool Bash/);
  assert.match(html, /href="\/system\/intercept"/);
  assert.equal(renderToStaticMarkup(createElement(RetestWaits, {})), "");
});
