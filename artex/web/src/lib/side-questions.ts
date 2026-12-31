import { t } from "@/i18n";
import { http } from "@/lib/api";

const sideStatuses = ["running", "completed", "failed", "cancelled", "interrupted"] as const;

export interface SideModel {
  model: string;
  name: string;
  format: string;
  profile_id: number;
}
export interface SideExchange {
  id: string;
  ordinal: number;
  client_request_id: string;
  question: string;
  answer: string;
  status: (typeof sideStatuses)[number];
  error?: string;
  model: SideModel;
  snapshot_at: string;
  created_at: string;
  sequence: number;
  context?: {
    phase?: "preparing" | "summarizing_history" | "compressing_snapshot" | "retrying" | "answering";
    recent_exchanges: number;
    history_summarized: boolean;
    snapshot_summarized: boolean;
    estimated_input_tokens?: number;
    input_budget?: number;
    output_tokens?: number;
    overflow_retried?: boolean;
  };
}
export interface SideHistory {
  items: SideExchange[];
  current: SideExchange | null;
  next_cursor: number;
  snapshot: { captured_at: string; model: SideModel; available: boolean; reason: string } | null;
}

async function request<T>(path: string, method = "GET", body?: unknown, signal?: AbortSignal): Promise<T> {
  return http<T>(path.replace(/^\/api/, ""), {
    method,
    signal,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

export const sideAPI = {
  // Only a valid empty page can confirm expiry. Reject malformed reads before
  // the hook updates its request ordering, cached history or active stream.
  history: async (parent: string, before = 0, access = false, signal?: AbortSignal) => {
    const data = await request<SideHistory>(
      `${parent}/side-questions?before=${before}${access ? "&access=1" : ""}`,
      "GET",
      undefined,
      signal,
    );
    if (
      !Array.isArray(data?.items) ||
      !Number.isSafeInteger(data.next_cursor) ||
      data.next_cursor < 0 ||
      (data.snapshot != null && typeof data.snapshot.model?.model !== "string") ||
      data.items.some(
        (item) =>
          typeof item?.id !== "string" ||
          !item.id ||
          !sideStatuses.includes(item.status) ||
          !Number.isSafeInteger(item.ordinal) ||
          !Number.isSafeInteger(item.sequence) ||
          typeof item.model?.model !== "string" ||
          typeof item.question !== "string" ||
          typeof item.answer !== "string",
      )
    ) {
      throw new Error(t("Failed to parse side-question data; please reopen the panel"));
    }
    return data;
  },
  ask: (parent: string, question: string, client_request_id: string) =>
    request<SideExchange>(`${parent}/side-questions`, "POST", { question, client_request_id }),
  clear: (parent: string, latest: string) =>
    request(`${parent}/side-questions?latest=${encodeURIComponent(latest)}`, "DELETE"),
  cancel: (id: string) => request(`/api/side-questions/${id}/cancel`, "POST"),
};

export function isBtwCommand(text: string) {
  return /^\/btw(?:\s|$)/.test(text.trim());
}
