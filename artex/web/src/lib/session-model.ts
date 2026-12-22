import type { Session, TaskLLMResolution } from "@/lib/types";

// sessionLane is the end of the engine's session id for a task session
// ("exp<N>-<lane>"), or undefined when the session makes no model calls.
export function sessionLane(session: Pick<Session, "role" | "seg" | "intent_id">): string | undefined {
  if (session.role === "planner") return "planner";
  if (session.role === "mainagent") return session.seg ? `main-s${session.seg}` : "main";
  if (session.role === "worker" && session.intent_id) return `worker-i${session.intent_id.replace(/^\D+/, "")}`;
  return undefined;
}

// configuredName names the configured model. Env-backed configs can arrive
// without a name, so the model id stands in.
export function configuredName(r: TaskLLMResolution): string {
  return r.name || r.model;
}
