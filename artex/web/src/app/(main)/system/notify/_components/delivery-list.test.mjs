import { createElement } from "react";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";

import { DeliveryList } from "./delivery-list.tsx";
import assert from "node:assert/strict";
import test from "node:test";

test("delivery filters identify the channel and status independently of their selected values", () => {
  const html = renderToStaticMarkup(
    createElement(QueryClientProvider, { client: new QueryClient() }, createElement(DeliveryList, { channels: [] })),
  );
  const filters = html.match(/<button\b[^>]*role="combobox"[^>]*>/g) ?? [];
  assert.deepEqual(
    filters.map((button) => button.match(/aria-label="([^"]+)"/)?.[1]),
    ["Channel", "Status"],
  );
});
