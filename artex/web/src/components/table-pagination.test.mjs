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

test("the table pagination chevrons mirror in right-to-left layouts", () => {
  const html = renderToStaticMarkup(
    createElement(TablePagination, {
      page: 1,
      pageSize: 10,
      total: 20,
      onPageChange: () => undefined,
      onPageSizeChange: () => undefined,
    }),
  );
  const previous = html.match(/<button\b[^>]*aria-label="Previous page"[^>]*>.*?<\/button>/)?.[0] ?? "";
  const next = html.match(/<button\b[^>]*aria-label="Next page"[^>]*>.*?<\/button>/)?.[0] ?? "";
  assert.match(previous, /rtl:rotate-180/);
  assert.match(next, /rtl:rotate-180/);
});
