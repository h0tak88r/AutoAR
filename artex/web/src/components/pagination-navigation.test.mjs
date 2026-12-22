import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { TablePagination } from "@/components/table-pagination";
import { PaginationEllipsis } from "@/components/ui/pagination";

import assert from "node:assert/strict";
import test from "node:test";

test("previous, numbered and next page buttons cannot submit a surrounding form", () => {
  const html = renderToStaticMarkup(
    createElement(TablePagination, {
      page: 2,
      pageSize: 10,
      total: 30,
      onPageChange: () => undefined,
      onPageSizeChange: () => undefined,
    }),
  );
  const navigation = html.match(/<nav\b.*?<\/nav>/s)?.[0] ?? "";
  const buttons = navigation.match(/<button\b[^>]*>/g) ?? [];
  assert.equal(buttons.length, 5);
  for (const button of buttons) assert.match(button, /\stype="button"/);
});

test("the pagination ellipsis hides only the decorative icon", () => {
  const html = renderToStaticMarkup(createElement(PaginationEllipsis));
  assert.doesNotMatch(html, /^<span[^>]*aria-hidden="true"/);
  assert.match(html, /<svg[^>]*aria-hidden="true"/);
  assert.match(html, />More pages<\/span>/);
});
