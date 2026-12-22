import type { TaskNode } from "@/lib/types";

// Display artifacts. Never merge these candidates into exploration nodes/edges.
export interface DreamerSource {
  kind: "activity" | "fact";
  id: string;
  origin: string;
  recorded_at?: string;
  text: string;
}
export interface DreamerProposal {
  record_id?: string;
  kind: "candidate_fact" | "relation" | "advice";
  text: string;
  relation?: string;
  from_fact_id?: string;
  to_fact_id?: string;
  evidence: { kind: "activity" | "fact"; id: string; quote: string }[];
}
export interface DreamerBatch {
  id: string;
  origin: "dreamer";
  created_at: string;
  sources: DreamerSource[];
  proposals: DreamerProposal[];
}
export interface DreamerPage {
  items: DreamerBatch[];
  next_before: string;
}

// A stored fact can be confirmed as a record without verifying its content.
export function isUnverifiedFact(node: TaskNode): boolean {
  if (node.type !== "fact" || node.state !== "confirmed") return false;
  if (node.origin === "dreamer") return true;
  if (!node.payload) return false;
  try {
    return JSON.parse(node.payload)?.provenance === "unverified";
  } catch {
    return false; // Legacy facts can contain plain text.
  }
}
