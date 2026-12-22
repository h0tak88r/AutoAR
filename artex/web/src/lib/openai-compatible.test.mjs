import {
  isCustomOpenAIBaseURL,
  OPENAI_COMPATIBLE_BASE_PLACEHOLDER,
  openAICompatiblePresetMissingBaseURL,
  openAICompatiblePresetSelected,
} from "./openai-compatible.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("isCustomOpenAIBaseURL treats a self-hosted or relayed host as custom", () => {
  assert.equal(isCustomOpenAIBaseURL("https://gw.example/v1"), true);
  assert.equal(isCustomOpenAIBaseURL("http://127.0.0.1:4000/v1"), true);
  assert.equal(isCustomOpenAIBaseURL("https://gw.example/llm/openai/v1"), true);
  assert.equal(isCustomOpenAIBaseURL("  https://gw.example/v1  "), true);
});

test("isCustomOpenAIBaseURL does not treat the public endpoint as custom", () => {
  assert.equal(isCustomOpenAIBaseURL("https://api.openai.com/v1"), false);
  assert.equal(isCustomOpenAIBaseURL("https://API.OpenAI.com/v1"), false);
  assert.equal(isCustomOpenAIBaseURL("https://api.openai.com/v1/chat/completions"), false);
});

test("isCustomOpenAIBaseURL treats an empty base URL as the public fallback", () => {
  assert.equal(isCustomOpenAIBaseURL(""), false);
  assert.equal(isCustomOpenAIBaseURL("   "), false);
  assert.equal(isCustomOpenAIBaseURL(null), false);
  assert.equal(isCustomOpenAIBaseURL(undefined), false);
});

test("isCustomOpenAIBaseURL treats an unparseable non-empty value as custom", () => {
  // Not the public endpoint, so the preset hint is the useful thing to show.
  assert.equal(isCustomOpenAIBaseURL("gw.example/v1"), true);
  assert.equal(isCustomOpenAIBaseURL("not a url"), true);
});

test("openAICompatiblePresetSelected re-derives the preset for a saved openai profile", () => {
  assert.equal(openAICompatiblePresetSelected("openai", "https://gw.example/v1"), true);
  assert.equal(openAICompatiblePresetSelected("openai", "https://api.openai.com/v1"), false);
  assert.equal(openAICompatiblePresetSelected("openai", ""), false);
});

test("openAICompatiblePresetSelected leaves every other format alone", () => {
  for (const format of ["anthropic", "openai-responses", "ollama", "bedrock-gateway", "", null, undefined]) {
    assert.equal(
      openAICompatiblePresetSelected(format, "https://gw.example/v1"),
      false,
      `format ${String(format)} should not select the preset`,
    );
  }
});

test("the preset placeholder names no vendor and bakes in no endpoint", () => {
  assert.equal(OPENAI_COMPATIBLE_BASE_PLACEHOLDER, "https://<host>/v1");
  assert.ok(!OPENAI_COMPATIBLE_BASE_PLACEHOLDER.includes("openai.com"));
  assert.ok(OPENAI_COMPATIBLE_BASE_PLACEHOLDER.endsWith("/v1"));
});

test("openAICompatiblePresetMissingBaseURL flags the preset saved with no base URL", () => {
  assert.equal(openAICompatiblePresetMissingBaseURL(true, ""), true);
  assert.equal(openAICompatiblePresetMissingBaseURL(true, "   "), true);
  assert.equal(openAICompatiblePresetMissingBaseURL(true, null), true);
  assert.equal(openAICompatiblePresetMissingBaseURL(true, undefined), true);
});

test("openAICompatiblePresetMissingBaseURL accepts a base URL under the preset", () => {
  assert.equal(openAICompatiblePresetMissingBaseURL(true, "https://gw.example/v1"), false);
  assert.equal(openAICompatiblePresetMissingBaseURL(true, "  https://gw.example/v1  "), false);
});

test("openAICompatiblePresetMissingBaseURL leaves the plain openai format alone", () => {
  assert.equal(openAICompatiblePresetMissingBaseURL(false, ""), false);
  assert.equal(openAICompatiblePresetMissingBaseURL(false, "https://api.openai.com/v1"), false);
});
