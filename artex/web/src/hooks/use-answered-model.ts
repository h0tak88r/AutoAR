"use client";

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";

// useAnsweredModel is the model that last answered in a session, or undefined before
// the first answer. It can differ from the configured one: the model gateway answers
// with another when the plan's limit is reached or a provider is down. session is the
// lane of a task session, or "conv-<id>" for a conversation.
export function useAnsweredModel(session: string | undefined, task?: string): string | undefined {
  const { data } = useQuery({
    queryKey: queryKeys.answeredModel(session ?? "", task),
    queryFn: () => api.answeredModel(session ?? "", task),
    enabled: Boolean(session),
    refetchInterval: 15_000,
  });
  return data || undefined;
}
