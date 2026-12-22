import { applyDslSuggestion, getDslSuggestions } from "./asset-dsl-search.tsx";
import assert from "node:assert/strict";
import test from "node:test";

const labels = (query, cursor = query.length) => getDslSuggestions(query, cursor).map((s) => s.label);

test("an open quoted value gets no suggestions", () => {
  for (const query of [
    'page_title="hello d',
    'page_title="admin ',
    'page_title="admin a',
    'page_title=="sign in o',
    'PAGE_TITLE="hello d',
    'page_title="login (d',
    'domain=example AND (page_title="hello d',
    '"hello d',
  ]) {
    assert.deepEqual(labels(query), [], query);
  }
});

test("a cursor inside a closed quoted value gets no suggestions", () => {
  const query = 'page_title="hello d" AND port==443';
  assert.deepEqual(labels(query, 'page_title="hello d'.length), []);
});

test("suggestions resume after the closing quote", () => {
  assert.deepEqual(labels('page_title="hello world" '), ["AND", "OR"]);
  assert.deepEqual(labels('page_title="hello world" a'), ["AND"]);
  assert.deepEqual(labels('page_title="hello world" AND dom'), ["domain"]);
  assert.deepEqual(labels('page_title="" '), ["AND", "OR"]);
});

test("a quote in the middle of a token is literal, as in the query parser", () => {
  assert.deepEqual(labels('page_title=17"monitor '), ["AND", "OR"]);
  assert.deepEqual(labels('17"monitor OR dom'), ["domain"]);
});

test("a quote after an unknown field name is literal, as in the query parser", () => {
  assert.deepEqual(labels('release="v1 OR dom'), ["domain"]);
  assert.deepEqual(labels('release="v1 '), ["AND", "OR"]);
});

test("field aliases of the query parser open a quoted value too", () => {
  for (const field of ["title", "technologies", "tech", "status"]) {
    assert.deepEqual(labels(`${field}="hello d`), [], field);
  }
});

test("unquoted queries keep their suggestions", () => {
  assert.deepEqual(labels("dom"), ["domain"]);
  assert.deepEqual(labels("domain"), ["domain=", "domain==", "domain!="]);
  assert.deepEqual(labels("domain=exa"), []);
  assert.deepEqual(labels("domain=example "), ["AND", "OR"]);
  assert.deepEqual(labels("(domain=example OR po"), ["port"]);
});

test("applying a suggestion replaces only the token at the cursor", () => {
  const query = 'page_title="hello world" AND dom';
  const [suggestion] = getDslSuggestions(query, query.length);
  const text = 'page_title="hello world" AND domain';
  assert.deepEqual(applyDslSuggestion(query, suggestion), { text, cursor: text.length });
});
