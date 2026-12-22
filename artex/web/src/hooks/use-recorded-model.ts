"use client";

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";
import { recordedModel } from "@/lib/session-model";

// Enough to pass over records of sessions whose id only starts the same.
const RECORDS = 20;

// useRecordedModel is the model that last answered in a session, or undefined when
// no answer is recorded (recording is a setting of the engine). session is the lane
// of a task session, or "conv-<id>" for a conversation.
export function useRecordedModel(session: string | undefined, task?: string): string | undefined {
  const { data } = useQuery({
    queryKey: queryKeys.recordedModel(session ?? "", task),
    queryFn: () => api.llmRecords({ session, task, size: RECORDS }).then((r) => r.records ?? []),
    enabled: Boolean(session),
    refetchInterval: 15_000,
  });
  return session && data ? recordedModel(data, session) : undefined;
}
