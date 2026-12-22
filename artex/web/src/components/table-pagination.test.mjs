import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { TablePagination } from "@/components/table-pagination";

import assert from "node:assert/strict";
import test from "node:test";

test("the table page-size combobox has a purpose-specific accessible name", () => {
  const html = renderToStaticMarkup(
    createElement(TablePagination, {
      page: 1,
      pageSize: 10,
      total: 20,
      onPageChange: () => undefined,
      onPageSizeChange: () => undefined,
    }),
  );
  const trigger = html.match(/<button\b[^>]*role="combobox"[^>]*>/)?.[0];
  assert.match(trigger ?? "", /aria-label="Rows per page"/);
});
