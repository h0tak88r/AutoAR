import {
  egressEntryKey,
  egressRecentLimit,
  newestFirstEgressEntries,
  olderEgressEntriesHidden,
} from "@/lib/task-egress-view";

import assert from "node:assert/strict";
import test from "node:test";

// One audit-tail entry as the server returns it (api.TaskEgressEntry shape).
function entry(overrides = {}) {
  return {
    task_id: "7",
    ts: "2026-12-06T01:39:43Z",
    host: "h.example",
    port: 443,
    resolved_ip: "1.2.3.4",
    protocol: "https-connect",
    decision: "allow",
    bytes: 10,
    ...overrides,
  };
}

test("newest first regardless of the stored order, capped at the card limit", () => {
  const entries = [
    entry({ ts: "2026-12-06T01:39:41Z", host: "old.example" }),
    entry({ ts: "2026-12-06T01:39:43Z", host: "new.example" }),
    entry({ ts: "2026-12-06T01:39:42Z", host: "mid.example" }),
  ];
  const recent = newestFirstEgressEntries(entries, egressRecentLimit);
  assert.deepEqual(
    recent.map((e) => e.host),
    ["new.example", "mid.example", "old.example"],
  );
  // The cap keeps the newest limit entries; the input slice is not mutated.
  assert.equal(entries.length, 3);
  const many = Array.from({ length: egressRecentLimit + 5 }, (_, i) =>
    entry({ ts: `2026-12-06T01:39:${String(i).padStart(2, "0")}Z`, host: `h${i}.example` }),
  );
  const capped = newestFirstEgressEntries(many, egressRecentLimit);
  assert.equal(capped.length, egressRecentLimit);
  assert.equal(capped[0].host, `h${egressRecentLimit + 4}.example`);
});

test("the older-entries notice fires when the card cap hides entries (#1066)", () => {
  // 11 to 100 entries: entries_truncated is false (the backend only sets it
  // above 100 entries or 256 KiB), but the card shows 10 — the notice must
  // still appear instead of truncating silently.
  const entries = Array.from({ length: 11 }, (_, i) => entry({ host: `h${i}.example` }));
  const recent = newestFirstEgressEntries(entries, egressRecentLimit);
  assert.equal(recent.length, 10);
  assert.equal(olderEgressEntriesHidden(entries.length, recent.length, false), true);
});

test("the older-entries notice stays hidden when nothing is hidden", () => {
  const entries = Array.from({ length: egressRecentLimit }, (_, i) => entry({ host: `h${i}.example` }));
  const recent = newestFirstEgressEntries(entries, egressRecentLimit);
  assert.equal(olderEgressEntriesHidden(entries.length, recent.length, false), false);
  assert.equal(olderEgressEntriesHidden(0, 0, false), false);
});

test("backend truncation shows the notice even when the returned entries fit the cap", () => {
  assert.equal(olderEgressEntriesHidden(3, 3, true), true);
});

test("two identical hits in the same timestamp get distinct row keys (#1066)", () => {
  const a = entry();
  const b = entry();
  assert.deepEqual(a, b); // identical content and timestamp
  const keyA = egressEntryKey(0, a);
  const keyB = egressEntryKey(1, b);
  assert.notEqual(keyA, keyB);
  // Distinct entries keep distinct keys too.
  assert.notEqual(egressEntryKey(0, a), egressEntryKey(0, entry({ host: "other.example" })));
});
