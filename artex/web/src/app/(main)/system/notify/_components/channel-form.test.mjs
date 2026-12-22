import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { CHANNEL_FIELDS } from "./channel-fields.ts";
import { ChannelSelect, ConfigField } from "./channel-form.tsx";
import assert from "node:assert/strict";
import test from "node:test";

test("the webhook method label points to the combobox trigger", () => {
  const def = CHANNEL_FIELDS.webhook.find((field) => field.key === "method");
  const html = renderToStaticMarkup(
    createElement(ConfigField, { def, value: "POST", isSecret: false, onChange: assert.fail }),
  );
  const labelFor = html.match(/<label\b[^>]*\bfor="([^"]+)"/)?.[1];
  const trigger = html.match(/<button\b[^>]*role="combobox"[^>]*>/)?.[0];
  assert.ok(labelFor);
  assert.equal(trigger?.match(/\bid="([^"]+)"/)?.[1], labelFor);
});

test("the channel type trigger stays labelled and disabled when editing", () => {
  const html = renderToStaticMarkup(
    createElement(ChannelSelect, { id: "n-kind", label: "Channel type", value: "webhook", disabled: true }),
  );
  assert.match(html, /<label\b[^>]*for="n-kind"[^>]*>Channel type<\/label>/);
  const trigger = html.match(/<button\b[^>]*role="combobox"[^>]*>/)?.[0] ?? "";
  assert.match(trigger, / id="n-kind"/);
  assert.match(trigger, / disabled=""/);
  assert.match(trigger, / aria-expanded="false"/);
});
