import {
  agentSession,
  agentStep,
  crewKey,
  idleReason,
  idleState,
  intentWorkers,
  roleName,
  shortModel,
} from "./agents-at-work.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const worker = (id, more = {}) => ({
  key: `intent:${id}`,
  role: "worker",
  node_id: id,
  title: "x",
  model: "deepseek-v4.1-flash",
  answered: true,
  thinking: false,
  since: "2026-12-22T10:00:00Z",
  ...more,
});

test("shortModel makes model ids readable", () => {
  const names = {
    "claude-opus-5-6": "Opus 5.6",
    "claude-mythos-5-2": "Mythos 5.2",
    "claude-sonnet-4-20250514": "Sonnet 4",
    "claude-3-5-sonnet-20241022": "Claude 3.5 Sonnet",
    "us.anthropic/claude-opus-5-6@20261101": "Opus 5.6",
    "deepseek-v4.1-flash": "DeepSeek V4.1 Flash",
    "deepseek/deepseek-v4.1-flash-1214": "DeepSeek V4.1 Flash",
    "openrouter/deepseek/deepseek-v4.1-flash:free": "DeepSeek V4.1 Flash",
    "gpt-5.2-codex": "GPT 5.2 Codex",
    "gpt-4o-2024-08-06": "GPT 4o",
    "meta-llama/Llama-3.3-70B-Instruct": "Llama 3.3 70B Instruct",
    "kimi-k2-latest": "Kimi K2",
  };
  for (const [id, name] of Object.entries(names)) assert.equal(shortModel(id), name, id);
  assert.equal(shortModel(""), "");
  assert.equal(shortModel("provider/"), "provider/", "nothing is left of it, so it stays as it is");
});

test("roleName keeps the names of the app and shows unknown roles as they are", () => {
  assert.equal(roleName("mainagent"), "Main Agent");
  assert.equal(roleName("planner"), "Planner");
  assert.equal(roleName("reporter"), "Report writer");
  assert.equal(roleName("auditor"), "auditor");
  assert.equal(roleName("constructor"), "constructor");
});

test("agentStep: an agent that waits for its model thinks, whatever its last step was", () => {
  const step = agentStep(worker("1", { thinking: true, tool: "Bash", doing: "Bash {}" }));
  assert.deepEqual(step, { kind: "thinking", text: "Thinking about the next step" });
  assert.equal(agentStep({ role: "planner", thinking: true }).text, "Planning the next steps");
  assert.equal(agentStep({ role: "judge", thinking: false }).text, "Checking whether a command may run");
});

test("agentStep: a call that needs approval says so", () => {
  assert.deepEqual(agentStep(worker("1", { approval: true, tool: "Bash", doing: "Bash {}" })), {
    kind: "approval",
    text: "Waiting for your approval",
  });
});

test("agentStep takes the telling value out of a tool's input", () => {
  const tool = (name, doing) => agentStep(worker("1", { tool: name, doing }));
  assert.deepEqual(tool("Bash", 'Bash {"description":"List users","command":"curl \\"https://a.example\\" | jq ."}'), {
    kind: "tool",
    tool: "Bash",
    text: 'curl "https://a.example" | jq .',
  });
  assert.equal(
    tool("Bash", 'Bash {"command":"echo one\\ntwo && curl https://a.exam…').text,
    "echo one\ntwo && curl https://a.exam…",
  );
  assert.equal(tool("Bash", 'Bash {"command":"printf \\"a\\…').text, 'printf "a…', "cut inside an escape");
  assert.deepEqual(tool("mcp__autoar__coverage", 'mcp__autoar__coverage {"host":"a.example","limit":5}'), {
    kind: "tool",
    tool: "autoar coverage",
    text: "a.example",
  });
  assert.equal(tool("Bash", "Bash curl -s https://a.example").text, "curl -s https://a.example");
  assert.equal(tool("graph_overview", "graph_overview {}").text, "");
  assert.equal(tool("graph_overview", "graph_overview").text, "");
  assert.equal(tool("set", 'set {"n":5}').text, '{"n":5}');
});

test("agentStep: the output of a tool, a text and a worker without a step do not look like a running tool", () => {
  assert.deepEqual(agentStep(worker("1", { tool: "Bash", doing: "HTTP/1.1 200 OK" })), {
    kind: "text",
    tool: "Bash",
    text: "HTTP/1.1 200 OK",
  });
  assert.deepEqual(agentStep(worker("1", { doing: " The login is fine. " })), {
    kind: "text",
    text: "The login is fine.",
  });
  assert.deepEqual(agentStep(worker("1")), { kind: "waiting", text: "Getting ready" });
});

test("agentSession names the session of the agents that have one", () => {
  assert.equal(agentSession(worker("12")), "intent:12");
  assert.equal(agentSession({ key: "plan", role: "planner" }), "plan");
  assert.equal(agentSession({ key: "main:2", role: "mainagent" }), "main:2");
  assert.equal(agentSession({ key: "goals", role: "goals" }), "plan");
  assert.equal(agentSession({ key: "judge", role: "judge" }), undefined);
  assert.equal(agentSession({ key: "dreamer", role: "dreamer" }), undefined);
});

test("crewKey changes with the set of agents only", () => {
  const before = crewKey([worker("1"), worker("2")]);
  assert.equal(crewKey([worker("2", { thinking: true }), worker("1", { model: "other" })]), before);
  assert.notEqual(crewKey([worker("1")]), before);
  assert.equal(crewKey([]), "");
});

test("intentWorkers keeps the same map until a worker or its model changes", () => {
  const first = intentWorkers([worker("1"), { ...worker("2"), role: "planner" }, worker("")], new Map());
  assert.deepEqual([...first], [["1", { model: "deepseek-v4.1-flash", answered: true }]]);
  assert.equal(intentWorkers([worker("1", { thinking: true, doing: "next" })], first), first);
  assert.notEqual(intentWorkers([worker("1", { model: "other" })], first), first);
  assert.notEqual(intentWorkers([worker("1", { answered: false })], first), first);
  assert.notEqual(intentWorkers([worker("3")], first), first);
  assert.equal(intentWorkers([], first).size, 0);
});

test("idleReason says why nobody works", () => {
  const reasons = {
    created: /not started/,
    queued: /queue/,
    paused: /paused/,
    done: /finished/,
    failed: /error/,
    timeout: /time/,
    running: /between two rounds/,
  };
  for (const [status, reason] of Object.entries(reasons)) assert.match(idleReason(status), reason);
  assert.match(idleReason("running", { stuck: true, modelRetryAt: "2026-12-22T10:00:00Z" }), /stuck/);
  assert.match(idleReason("paused", { stuck: true, starting: true }), /paused/);
  assert.match(idleReason("running", { starting: true }), /starting/);
  assert.match(
    idleReason("running", { starting: true, modelRetryAt: "2026-12-22T10:00:00Z" }),
    /No model answers.*12\/22/,
  );
  assert.match(idleReason("running", { planRetryAt: "2026-12-22T10:00:00Z" }), /planning round failed.*12\/22/);
});

test("a hunt is called stuck only when it goes on after a person acted", () => {
  const at = "2026-12-22T10:00:00Z";
  const says = (hunt) =>
    idleReason(
      "running",
      idleState({ planning: null, chainExhausted: false, starting: false, questions: [], ...hunt }),
    );
  const gaveUp = { state: "needs_attention", next_check_at: null };
  const question = [{ key: "main:0", text: "Which code did you get?" }];
  assert.match(says({}), /between two rounds/);
  // These need a person.
  assert.match(says({ planning: gaveUp }), /stuck/);
  assert.match(says({ questions: question }), /stuck/);
  assert.match(says({ chainExhausted: true, answer: { model_retry_at: at } }), /stuck/); // no model is left to try
  // These go on by themselves.
  for (const state of ["stalled", "retrying"]) {
    assert.match(says({ planning: { state, next_check_at: at } }), /planning round failed.*12\/22/, state);
  }
  assert.match(says({ planning: gaveUp, answer: { model_retry_at: at } }), /No model answers.*12\/22/);
  assert.match(says({ questions: question, answer: { model_retry_at: at } }), /No model answers.*12\/22/);
});
