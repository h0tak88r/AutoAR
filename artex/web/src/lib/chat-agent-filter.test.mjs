import { nextSelectedIdForAgentFilter, resolveDraftAgentKey } from "./chat-agent-filter.ts";
import assert from "node:assert/strict";
import test from "node:test";

const CONVS = [
  { id: 10, agent_key: "auto" },
  { id: 20, agent_key: "recon" },
];

const AGENTS = [{ key: "auto" }, { key: "recon" }, { key: "reporter" }];

test("nextSelectedIdForAgentFilter clears selectedId when open conversation does not match", () => {
  assert.equal(nextSelectedIdForAgentFilter(10, CONVS, "recon"), null);
  assert.equal(nextSelectedIdForAgentFilter(20, CONVS, "auto"), null);
  assert.equal(nextSelectedIdForAgentFilter(999, CONVS, "recon"), null);
});

test("nextSelectedIdForAgentFilter keeps selectedId when filter matches or is cleared", () => {
  assert.equal(nextSelectedIdForAgentFilter(10, CONVS, "auto"), 10);
  assert.equal(nextSelectedIdForAgentFilter(20, CONVS, "recon"), 20);
  assert.equal(nextSelectedIdForAgentFilter(20, CONVS, null), 20);
  assert.equal(nextSelectedIdForAgentFilter(null, CONVS, "recon"), null);
});

test("resolveDraftAgentKey defaults to filtered agent and syncs on filter changes", () => {
  // Initial mount with filter already selected.
  assert.equal(resolveDraftAgentKey("", AGENTS, "recon", true), "recon");
  // Agents arrive asynchronously after mount with filter set.
  assert.equal(resolveDraftAgentKey("", AGENTS, "recon", false), "recon");
  // Switching sidebar filter updates an active draft picker.
  assert.equal(resolveDraftAgentKey("auto", AGENTS, "reporter", true), "reporter");
  // Clearing sidebar filter resets back to auto.
  assert.equal(resolveDraftAgentKey("reporter", AGENTS, null, true), "auto");
});

test("resolveDraftAgentKey preserves manual picker selection and falls back for unknown filter", () => {
  // Manual override is kept when agents refresh without a filter change.
  assert.equal(resolveDraftAgentKey("reporter", AGENTS, "recon", false), "reporter");
  // Disabled/historical agent not in chatAgents falls back to auto.
  assert.equal(resolveDraftAgentKey("", AGENTS, "deleted-agent", true), "auto");
  assert.equal(resolveDraftAgentKey("recon", AGENTS, "deleted-agent", true), "recon");
  assert.equal(resolveDraftAgentKey("", [], "recon", true), "");
});
