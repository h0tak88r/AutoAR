import type { LLMRecordItem, Session, TaskLLMResolution } from "@/lib/types";

// The model gateway may answer with another model than the one configured (the
// plan's limit is reached, a provider is down). The LLM record of the answer has
// the model that really replied, so that one is shown when there is a record.

// sessionLane is the end of the engine's session id for a task session
// ("exp<N>-<lane>"), or undefined when the session makes no model calls.
export function sessionLane(session: Pick<Session, "role" | "seg" | "intent_id">): string | undefined {
  if (session.role === "planner") return "planner";
  if (session.role === "mainagent") return session.seg ? `main-s${session.seg}` : "main";
  if (session.role === "worker" && session.intent_id) return `worker-i${session.intent_id.replace(/^\D+/, "")}`;
  return undefined;
}

// recordedModel is the model of the newest successful answer of one session. The
// server matches session ids by substring ("worker-i1" also finds "worker-i12"),
// so the id is compared in full here.
export function recordedModel(records: readonly LLMRecordItem[], session: string): string | undefined {
  let newest: LLMRecordItem | undefined;
  for (const record of records) {
    if (!record.model || record.error || record.session_id.replace(/^exp\d+-/, "") !== session) continue;
    if (!newest || record.id > newest.id) newest = record;
  }
  return newest?.model;
}

// configuredName names the configured model. Env-backed configs can arrive
// without a name, so the model id stands in.
export function configuredName(r: TaskLLMResolution): string {
  return r.name || r.model;
}
