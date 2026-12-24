import { dailyTokensNew, dailyTokensOld, firstTokenDay } from "./token-chart.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("the daily chart counts today as one of the selected days", () => {
  const now = Date.parse("2026-01-03T00:30:00Z");
  assert.equal(firstTokenDay(7, now), "2025-12-28");
  assert.equal(firstTokenDay(30, now), "2025-12-05");
  assert.equal(firstTokenDay(90, now), "2025-10-06");
  assert.equal(firstTokenDay(180, now), "2025-07-08");
  assert.equal(firstTokenDay(365, now), "2025-01-04");
});

test("the daily chart advances at UTC midnight across leap days and daylight saving changes", () => {
  assert.equal(firstTokenDay(7, Date.parse("2024-03-05T23:59:59Z")), "2024-02-28");
  assert.equal(firstTokenDay(7, Date.parse("2024-03-06T00:00:00Z")), "2024-02-29");
  assert.equal(firstTokenDay(7, Date.parse("2026-11-02T00:30:00Z")), "2026-10-27");
});

const day = "2026-03-10";
const all = { cutoff: "2026-03-04", tab: "all", defaultProfileId: 1 };
const profiles = new Map([
  ["main", 1],
  ["second", 2],
]);
const tokens = (input, output, cacheRead, cacheWrite = 0) => ({
  input_tokens: input,
  output_tokens: output,
  cache_read_tokens: cacheRead,
  cache_write_tokens: cacheWrite,
});

// The same usage in each view's own record shape, so every case runs against both.
const views = {
  old: (rows, filter) =>
    dailyTokensOld(
      [],
      rows.map((r) => ({
        llm_profile_id: profiles.get(r.profile) ?? null,
        created_at: `${r.date}T12:00:00Z`,
        ...r.use,
      })),
      filter,
    ),
  new: (rows, filter) =>
    dailyTokensNew(
      rows.map((r) => ({ profile_name: r.profile, date: r.date, ...r.use })),
      profiles,
      filter,
    ),
};
const row = (use, profile = "main", date = day) => ({ use, profile, date });
const bar = (input, cacheRead, output, date = "03-10") => ({ date, input, cacheRead, output });
const height = (b) => b.input + b.cacheRead + b.output;

for (const [view, daily] of Object.entries(views)) {
  for (const [name, use, expected] of [
    ["no cache reads", tokens(100, 20, 0), bar(100, 0, 20)],
    ["partial cache reads", tokens(100, 20, 60), bar(40, 60, 20)],
    ["fully cached input", tokens(100, 20, 100), bar(0, 100, 20)],
    ["cache reads above input", tokens(100, 20, 150), bar(0, 100, 20)],
    ["negative cache reads", tokens(100, 20, -10), bar(100, 0, 20)],
    ["no consumption", tokens(0, 0, 0), bar(0, 0, 0)],
    ["cache writes stay in uncached input", tokens(100, 20, 60, 30), bar(40, 60, 20)],
  ]) {
    test(`${view} view: ${name}`, () => {
      const bars = daily([row(use)], all);
      assert.deepEqual(bars, [expected]);
      assert.equal(height(bars[0]), use.input_tokens + use.output_tokens);
    });
  }

  test(`${view} view: excess cache reads cannot consume another profile's uncached input`, () => {
    const rows = [row(tokens(100, 20, 150)), row(tokens(100, 10, 0), "second")];
    assert.deepEqual(daily(rows, all), [bar(100, 100, 30)]);
  });

  test(`${view} view: adds up records and profiles per day, and filters by profile`, () => {
    const rows = [
      row(tokens(100, 20, 60)),
      row(tokens(50, 5, 50)),
      row(tokens(30, 3, 10), "second"),
      row(tokens(7, 1, 2), "main", "2026-03-09"),
    ];
    assert.deepEqual(daily(rows, all), [bar(5, 2, 1, "03-09"), bar(60, 120, 28)]);
    assert.deepEqual(daily(rows, { ...all, tab: 1 }), [bar(5, 2, 1, "03-09"), bar(40, 110, 25)]);
    assert.deepEqual(daily(rows, { ...all, tab: 2 }), [bar(20, 10, 3)]);
    assert.deepEqual(daily(rows, { ...all, tab: 3 }), []);
  });

  test(`${view} view: keeps the first day of the range and drops the day before`, () => {
    const rows = [row(tokens(10, 1, 4), "main", "2026-03-04"), row(tokens(99, 9, 9), "main", "2026-03-03")];
    assert.deepEqual(daily(rows, all), [bar(6, 4, 1, "03-04")]);
  });
}

test("old view: counts task totals with conversations, and a task without usage as zero", () => {
  const tasks = [
    { llm_profile_id: null, created_at: `${day}T01:00:00Z`, tokens: tokens(100, 20, 60) },
    { llm_profile_id: 2, created_at: `${day}T02:00:00Z` },
  ];
  const conversations = [{ llm_profile_id: 2, created_at: `${day}T03:00:00Z`, ...tokens(10, 2, 10) }];
  assert.deepEqual(dailyTokensOld(tasks, conversations, all), [bar(40, 70, 22)]);
  assert.deepEqual(dailyTokensOld(tasks, conversations, { ...all, tab: 1 }), [bar(40, 60, 20)]);
});

test("new view: usage under a renamed or deleted profile counts toward the default one", () => {
  const rows = [{ profile_name: "gone", date: day, ...tokens(100, 20, 60) }];
  assert.deepEqual(dailyTokensNew(rows, profiles, { ...all, tab: 1 }), [bar(40, 60, 20)]);
});
