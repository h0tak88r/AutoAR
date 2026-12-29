import { createElement } from "react";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

// Members have these pages as admins do, without the MCP servers: the server refuses them
// those. While the role is not known, every button is for reading.
const { queryKeys } = await import("@/lib/query/keys");
const { AgentEditor } = await import("@/components/agent-editor");
const page = async (path) => (await import(`@/app/(main)/system/${path}/page`)).default;

const agent = { id: "9", key: "scout", name: "Scout", role: "worker", builtin: false, enabled: true };
const detail = { agent, prompt: "Look around.", versions: [], variables: [], visibility: { mcp: [], skill: [] } };
const tool = { key: "Bash", system: true, description: "", schema: {}, agents: [], enabled: true };
const skill = { name: "recon", files: ["SKILL.md"], calls: 0, tasks: 0, usage_agents: [] };
const rule = { id: 1, enabled: true, pattern: "x", action: "ask", match_target: "tool_name", match_type: "string" };

const models = {
  agents: [
    {
      key: "scout",
      name: "Scout",
      provider: "vercel",
      model: "vendor/a",
      usual: { provider: "vercel", model: "vendor/b" },
    },
    { key: "dreamer", name: "Dreamer", provider: "", model: "", usual: { provider: "vercel", model: "vendor/b" } },
  ],
  providers: [{ id: "vercel", name: "Vercel", ready: true, lists: true }],
};

function render(role, Page, props) {
  const client = new QueryClient();
  client.setQueryData(queryKeys.me(), { username: "bob", role });
  client.setQueryData(queryKeys.agents(), [agent]);
  client.setQueryData(queryKeys.getAgent(agent.key), detail);
  client.setQueryData(queryKeys.agentModels(), models);
  client.setQueryData(queryKeys.tools(), [tool]);
  client.setQueryData(queryKeys.skills(), [skill]);
  client.setQueryData(queryKeys.interceptRules(), [rule]);
  client.setQueryData(queryKeys.assetInterceptRules(), [{ ...rule, kind: "cidr" }]);
  return renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(Page, props)));
}

// buttons names everything a person can press. A switch has no name here, only its role.
function buttons(html) {
  return [...html.matchAll(/<button\b([^>]*)>(.*?)<\/button>/gs)]
    .filter(([, attributes]) => !attributes.includes(' disabled=""'))
    .map(
      ([, attributes, body]) =>
        /(?:title|aria-label)="([^"]*)"/.exec(attributes)?.[1] ??
        (body.replace(/<[^>]*>/g, "").trim() || /role="(\w+)"/.exec(attributes)?.[1]),
    );
}

for (const { name, Page, props, reading, all } of [
  { name: "Agent", Page: await page("agents"), reading: /^(Scout|Dreamer)/, all: ["Create agent", "Delete agent"] },
  {
    name: "an agent",
    Page: AgentEditor,
    props: { agentKey: agent.key },
    reading: /^(Config &amp; Prompt|Wrap-up Prompt|Skill|Tools|Triggers)$/,
    all: ["MCP", "combobox", "vendor/a", "switch", "Render preview"],
  },
  { name: "Tools", Page: await page("tools"), reading: /^(System tools|Custom tools|Bash.*)$/, all: [] },
  {
    name: "Skill",
    Page: await page("skills"),
    reading: /^recon$/,
    all: ["Create skill", "Upload a .zip archive containing SKILL.md", "New file", "New folder", "Delete skill"],
  },
  {
    name: "Interception Rules",
    Page: await page("intercept/rules"),
    reading: /^(Interception rules|Model config)$/,
    all: ["Adjust scope", "Create rule", "switch"],
  },
  {
    name: "Asset Interception",
    Page: await page("intercept/assets"),
    reading: /^$/,
    all: ["Create rule", "switch"],
  },
]) {
  test(`${name}: members get every button except the MCP servers`, () => {
    const changing = (role) => buttons(render(role, Page, props)).filter((button) => !reading.test(button));
    assert.deepEqual(changing("admin"), all);
    assert.deepEqual(
      changing("member"),
      all.filter((button) => button !== "MCP"),
    );
    assert.deepEqual(changing(undefined), []);
  });
}

test("members change a prompt", () => {
  const prompt = (role) =>
    /<textarea\b[^>]*>Look around\.<\/textarea>/.exec(render(role, AgentEditor, { agentKey: agent.key }))[0];
  assert.match(prompt(undefined), / readOnly=""/);
  assert.doesNotMatch(prompt("member"), / readOnly=""/);
  assert.doesNotMatch(prompt("admin"), / readOnly=""/);
});
