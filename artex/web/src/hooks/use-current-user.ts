"use client";

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";

const RETRY_MS = 5000;

// useCurrentUser is the signed-in AutoAR user. The role only decides what the
// pages offer; the server checks every request itself.
export function useCurrentUser() {
  const { data, error, refetch } = useQuery({
    queryKey: queryKeys.me(),
    queryFn: api.me,
    staleTime: Number.POSITIVE_INFINITY,
    // Without a role the admin entries stay hidden, so keep asking while the engine is away.
    refetchInterval: (query) => (query.state.data ? false : RETRY_MS),
  });
  return { username: data?.username ?? "", role: data?.role, error, refetch };
}
