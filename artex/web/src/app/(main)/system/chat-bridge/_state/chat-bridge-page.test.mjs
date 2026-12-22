import { createElement } from "react";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";

import { intlLocale } from "@/i18n";
import { queryKeys } from "@/lib/query/keys";

import ChatBridgePage from "../page.tsx";
import assert from "node:assert/strict";
import test from "node:test";

test("the last poll time is formatted for the interface language", (t) => {
  const format = t.mock.method(Date.prototype, "toLocaleString", () => "formatted time");
  const client = new QueryClient();
  client.setQueryData(queryKeys.chatBridges(), [
    {
      kind: "telegram",
      configured: true,
      enabled: true,
      config: {},
      allowed_chats: [],
      status: { state: "online", last_poll_at: "2026-12-05T18:07:09Z" },
    },
  ]);
  const html = renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(ChatBridgePage)));
  assert.match(html, /Last poll: formatted time/);
  assert.deepEqual(format.mock.calls[0].arguments, [intlLocale]);
});
