import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { TaskArchiveOverview } from "./task-archive-overview.tsx";
import assert from "node:assert/strict";
import test from "node:test";

const archive = {
  id: 17,
  task_id: 42,
  task_name: "Archived sample",
  task_description: "Full description\nwith a second line",
  task_goal: "Original goal",
  original_status: "done",
  category_name: "Project A",
  source_task_ids: [7, 12],
  archived_at: "2026-04-01T10:00:00Z",
  original_size: 1048576,
  compressed_size: 262144,
  storage: "s3",
  aggregate_stats: {
    tokens: { calls: 5, input_tokens: 12345, output_tokens: 6789, cache_read_tokens: 0, cache_write_tokens: 15 },
    skills: { "example skill": 3 },
    tools: { example_tool: 4 },
    findings: { critical: 2, low: 1 },
  },
  data_counts: { records: 321 },
  error: "Archive detail warning",
  warnings: ["Warning <script>alert(1)</script>", "Warning <script>alert(1)</script>"],
};

const render = (value) => renderToStaticMarkup(createElement(TaskArchiveOverview, { archive: value }));

test("archived overview renders metadata, storage and stored aggregate counts", () => {
  const html = render(archive);
  for (const expected of [
    "Archived sample",
    "Full description",
    "with a second line",
    "Original goal",
    "Completed",
    "Project A",
    "#7, #12",
    "1.0 MB",
    "256.0 KB",
    "Object storage",
    "12,345",
    "6,789",
    "example skill",
    "example_tool",
    "Critical",
    "Low",
    "records",
    "321",
    "Archive detail warning",
  ]) {
    assert.ok(html.includes(expected), `overview omits ${expected}`);
  }
  assert.match(html, /Archived at<\/dt><dd[^>]*>[^—<]+/);
  assert.match(html, /Cache read<\/dt><dd[^>]*>0<\/dd>/);
  assert.equal(html.match(/Warning &lt;script&gt;alert\(1\)&lt;\/script&gt;/g)?.length, 1);
  assert.doesNotMatch(html, /<script>/i);
});

test("older or incomplete archives render missing statistics and metadata without inventing values", () => {
  const html = render({
    ...archive,
    task_name: "",
    task_description: "",
    task_goal: "",
    category_name: "",
    archived_at: "invalid",
    source_task_ids: null,
    original_size: 0,
    compressed_size: 0,
    storage: undefined,
    aggregate_stats: {},
    data_counts: {},
    warnings: [],
    error: "",
  });
  assert.ok(html.includes("AutoAi run #42"));
  assert.ok(html.includes("Uncategorized"));
  assert.equal(html.match(/No data/g)?.length, 4);
  assert.match(html, /Input tokens<\/dt><dd[^>]*>—<\/dd>/);
  assert.doesNotMatch(html, /Invalid Date|undefined|NaN|<h3[^>]*>Warnings<\/h3>/);
});
