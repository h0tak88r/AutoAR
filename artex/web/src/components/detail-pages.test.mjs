import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

// AutoAR moves its frame from one hunt or finding straight to another. The page must
// start anew then: its buttons act on the id in the address, whatever it still shows.
const { SearchParamsContext } = createRequire(import.meta.url)(
  "next/dist/shared/lib/hooks-client-context.shared-runtime",
);
const pages = {
  hunt: (await import("@/app/(main)/function/tasks/detail/page")).default,
  finding: (await import("@/app/(main)/function/findings/detail/page")).default,
};

// innerKey is the React key under which the page's content is mounted for a query.
function innerKey(Page, query) {
  let key;
  function Probe() {
    const child = Page().props.children;
    key = child.type(child.props).key;
    return null;
  }
  const probe = createElement(Probe);
  renderToStaticMarkup(createElement(SearchParamsContext.Provider, { value: new URLSearchParams(query) }, probe));
  return key;
}

for (const [name, Page] of Object.entries(pages)) {
  test(`another ${name} is a new page`, () => {
    assert.notEqual(innerKey(Page, "id=3"), innerKey(Page, "id=4"));
    assert.equal(innerKey(Page, "id=3"), innerKey(Page, "id=3&tab=x"));
  });
}
