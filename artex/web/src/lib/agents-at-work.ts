import { t } from "@/i18n";
import { formatShortDateTime } from "@/lib/format";
import type { TaskPlanning, TaskStatus, WorkerQuestion, WorkingAgent, WorkingAgents } from "@/lib/types";

// What the Graph tab says about the agents at work: their names, short model
// names, the current step in plain words, and why nobody works.

const roleNames: Record<string, string> = {
  mainagent: t("Main Agent"),
  goals: t("Goals"),
  planner: t("Planner"),
  dreamer: "Dreamer",
  worker: t("Worker"),
  judge: t("Judge"),
  btw: t("Side question"),
  reporter: t("Report writer"),
  retester: t("Vulnerability retest"),
  compactor: t("Summarizer"),
};

export function roleName(role: string): string {
  return Object.hasOwn(roleNames, role) ? roleNames[role] : role;
}

// What an agent thinks about while it waits for its model.
const roleThoughts: Record<string, string> = {
  goals: t("Splitting the AutoAi run into goals"),
  planner: t("Planning the next steps"),
  dreamer: t("Looking for new ideas to test"),
  judge: t("Checking whether a command may run"),
  btw: t("Answering a side question"),
  reporter: t("Writing the report of a finding"),
  retester: t("Testing a finding again"),
  compactor: t("Summarizing earlier work"),
};

const brandNames: Record<string, string> = { deepseek: "DeepSeek", gpt: "GPT", glm: "GLM", openai: "OpenAI" };

// shortModel makes a model id readable: "claude-opus-5-6" → "Opus 5.6",
// "deepseek/deepseek-v4.1-flash-1214" → "DeepSeek V4.1 Flash".
export function shortModel(id: string): string {
  const name = id
    .trim()
    .replace(/^.*\//, "") // provider
    .replace(/[:@].*$/, "") // variant or date of a gateway
    .replace(/-(latest|\d{8}|\d{4}-\d{2}-\d{2}|(0[1-9]|1[0-2])\d{2})$/, "") // release date
    .replace(/^claude-(?=[a-z])/i, "");
  const words: string[] = [];
  let afterNumber = false;
  for (const part of name.split(/[-_]/).filter(Boolean)) {
    const number = /^\d{1,2}$/.test(part);
    if (number && afterNumber) words[words.length - 1] += `.${part}`;
    else words.push(Object.hasOwn(brandNames, part) ? brandNames[part] : part[0].toUpperCase() + part.slice(1));
    afterNumber = number;
  }
  return words.join(" ") || id;
}

export type AgentStep = {
  kind: "thinking" | "tool" | "text" | "waiting" | "approval";
  tool?: string;
  text: string;
};

// agentStep is what an agent does now.
export function agentStep(a: Pick<WorkingAgent, "role" | "thinking" | "tool" | "doing" | "approval">): AgentStep {
  const thought = Object.hasOwn(roleThoughts, a.role) ? roleThoughts[a.role] : t("Thinking about the next step");
  if (a.approval) return { kind: "approval", text: t("Waiting for your approval") };
  if (a.thinking) return { kind: "thinking", text: thought };
  const doing = a.doing?.trim() ?? "";
  if (a.tool) {
    // A call is stored as "<tool> <input>", its result as the output alone.
    const call = doing === a.tool || doing.startsWith(`${a.tool} `);
    if (call) return { kind: "tool", tool: toolName(a.tool), text: toolInput(doing.slice(a.tool.length).trim()) };
    return { kind: "text", tool: toolName(a.tool), text: doing };
  }
  if (doing) return { kind: "text", text: doing };
  return { kind: "waiting", text: a.role === "worker" ? t("Getting ready") : thought };
}

// toolName drops the prefix of MCP tools: "mcp__autoar__coverage" → "autoar coverage".
function toolName(tool: string): string {
  return tool.replace(/^mcp__/, "").replace(/__/g, " ");
}

// The input fields that say most about a call, the best first.
const inputFields = [
  "command",
  "url",
  "query",
  "pattern",
  "file_path",
  "path",
  "host",
  "domain",
  "target",
  "summary",
  "text",
  "title",
  "description",
];

// toolInput takes the telling value out of a call's JSON input. The engine cuts the
// input at about 200 characters, so the JSON is often incomplete.
function toolInput(raw: string): string {
  if (!raw.startsWith("{")) return raw;
  if (/^\{\s*\}$/.test(raw)) return "";
  const values = new Map<string, string>();
  for (const [, key, value] of raw.matchAll(/"([\w-]+)"\s*:\s*"((?:\\.|[^"\\])*)/g)) {
    if (value && !values.has(key)) values.set(key, value);
  }
  const best = inputFields.find((field) => values.has(field)) ?? values.keys().next().value;
  return best === undefined ? raw : unescapeJSON(values.get(best) ?? "");
}

function unescapeJSON(body: string): string {
  try {
    return JSON.parse(`"${body}"`);
  } catch {
    return body.replace(/\\(.)/g, (_, c: string) => (c === "n" || c === "r" || c === "t" ? " " : c)); // cut inside an escape
  }
}

// agentSession is the key of the agent's session in the Sessions tab, or undefined
// when it has none. The goals agent writes into the planner's session.
export function agentSession(a: Pick<WorkingAgent, "key" | "role">): string | undefined {
  if (a.role === "goals") return "plan";
  return a.role === "worker" || a.role === "planner" || a.role === "mainagent" ? a.key : undefined;
}

// crewKey changes when an agent starts or stops, not when one goes on to its next step.
export function crewKey(agents: readonly Pick<WorkingAgent, "key">[]): string {
  return agents
    .map((a) => a.key)
    .sort()
    .join(" ");
}

export type IntentWorker = Pick<WorkingAgent, "model" | "answered">;

// intentWorkers maps the id of each intent with a worker to that worker. It returns
// prev when nothing in it changed, so the graph does not render for every answer.
export function intentWorkers(
  agents: readonly WorkingAgent[],
  prev: ReadonlyMap<string, IntentWorker>,
): ReadonlyMap<string, IntentWorker> {
  const next = new Map<string, IntentWorker>();
  for (const a of agents) {
    if (a.role === "worker" && a.node_id) next.set(a.node_id, { model: a.model, answered: a.answered });
  }
  const same =
    next.size === prev.size &&
    [...next].every(([id, w]) => prev.get(id)?.model === w.model && prev.get(id)?.answered === w.answered);
  return same ? prev : next;
}

export interface IdleState {
  /** The hunt runs but waits for a person: its planner gave up or no model is left. The top of the page explains it. */
  stuck?: boolean;
  /** No check was planned yet. */
  starting?: boolean;
  /** No model answered; the workers try again then. */
  modelRetryAt?: string | null;
  /** The last planning round failed; the next one starts then. */
  planRetryAt?: string | null;
}

// idleState is what idleReason goes by. Only a hunt that goes on after a person acted is stuck: a
// stalled planner is asked again by itself, and a hunt that waits for a model tries again by itself.
export function idleState(hunt: {
  planning: TaskPlanning | null;
  chainExhausted: boolean;
  starting: boolean;
  questions: readonly WorkerQuestion[];
  answer?: WorkingAgents;
}): IdleState {
  const modelRetryAt = hunt.answer?.model_retry_at;
  const asks = hunt.planning?.state === "needs_attention" || hunt.questions.length > 0;
  return {
    stuck: hunt.chainExhausted || (asks && !modelRetryAt),
    starting: hunt.starting,
    modelRetryAt,
    planRetryAt: hunt.planning?.next_check_at,
  };
}

const clock = (iso: string) => formatShortDateTime(iso, { seconds: false });

// idleReason says why nobody works.
export function idleReason(status: TaskStatus, idle: IdleState = {}): string {
  switch (status) {
    case "created":
      return t("Nobody is at work: the AutoAi run has not started yet.");
    case "queued":
      return t("Nobody is at work: the AutoAi run waits in the queue for its turn.");
    case "paused":
      return t("Nobody is at work: the AutoAi run is paused.");
    case "done":
      return t("Nobody is at work: the AutoAi run is finished.");
    case "failed":
      return t("Nobody is at work: the AutoAi run stopped with an error.");
    case "timeout":
      return t("Nobody is at work: the AutoAi run used up its time.");
    default:
      if (idle.stuck) return t("Nobody is at work: the AutoAi run is stuck and needs you. See the top of the page.");
      if (idle.modelRetryAt) {
        return t("No model answers right now. The AutoAi run goes on by itself: next try {time}.", {
          time: clock(idle.modelRetryAt),
        });
      }
      if (idle.planRetryAt) {
        return t("The last planning round failed. The next one starts {time}.", { time: clock(idle.planRetryAt) });
      }
      if (idle.starting) return t("The AutoAi run is starting. The first agents show up here in a moment.");
      return t("Nobody is at work right now: the AutoAi run is between two rounds.");
  }
}
