import { BASE_PATH, withBasePath } from "@/lib/base-path";

import nextConfig from "../next.config.mjs";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

test("next.config.mjs and the helper use the same base path", () => {
  assert.equal(nextConfig.basePath, BASE_PATH);
});

test("withBasePath prefixes once and only whole segments", () => {
  assert.equal(withBasePath("/api/tasks?x=/hunt"), "/hunt/api/tasks?x=/hunt");
  assert.equal(withBasePath("/hunt/api/tasks"), "/hunt/api/tasks");
  assert.equal(withBasePath("/hunt"), "/hunt");
  assert.equal(withBasePath("/hunts/x"), "/hunt/hunts/x");
  assert.equal(withBasePath("/"), "/hunt/");
});

// Next prefixes <Link> and the router only. A literal absolute path in a plain tag
// or in window.location would leave the app for one of AutoAR's own pages.
test("no plain tag or window.location uses an unprefixed absolute path", () => {
  const src = new URL("../src/", import.meta.url);
  const bad = [
    /<(?:a|img|source|video|iframe)\b[^>]*\s(?:href|src|srcSet)=(?:"\/|\{`\/|\{"\/)/,
    /location(?:\.href\s*=|\.(?:assign|replace)\()\s*[`"']\//,
    /window\.open\(\s*[`"']\//,
  ];
  const offenders = [];
  for (const file of readdirSync(src, { recursive: true }).map(String)) {
    if (!/\.tsx?$/.test(file)) continue;
    const text = readFileSync(new URL(file, src), "utf8");
    if (bad.some((pattern) => pattern.test(text))) offenders.push(file);
  }
  assert.deepEqual(offenders, []);
});
