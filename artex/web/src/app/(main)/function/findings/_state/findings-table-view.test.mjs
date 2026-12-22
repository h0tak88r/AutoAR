import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(
  process.env.FINDINGS_TABLE_SOURCE ?? new URL("../_components/findings-table.tsx", import.meta.url),
  "utf8",
);

test("findings list shows the persisted finding ID", () => {
  assert.ok(
    /\{f\.finding_id && \(\s*<Badge[^>]*>\s*#\{f\.finding_id\}\s*<\/Badge>/s.test(source),
    "expected a dedicated #<finding_id> badge in each persisted finding row",
  );
});
