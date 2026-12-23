"use client";

import * as React from "react";

import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { Blocker } from "@/lib/types";

// useBlockers polls what waits for a person in a hunt. It keeps the last good answer when a
// poll fails, and an older poll does not bring back what was just answered.
export function useBlockers(taskId: string): { blockers: Blocker[]; reload: () => Promise<void> } {
  const [blockers, setBlockers] = React.useState<Blocker[]>([]);
  const asked = React.useRef(0);
  const reload = React.useCallback(async () => {
    const mine = ++asked.current;
    try {
      const next = await api.taskBlockers(taskId);
      if (mine !== asked.current) return;
      setBlockers((cur) => (JSON.stringify(cur) === JSON.stringify(next) ? cur : next));
    } catch {
      // The next poll asks again.
    }
  }, [taskId]);

  React.useEffect(() => {
    setBlockers([]);
    void reload();
    return setVisibleInterval(reload, 10_000);
  }, [reload]);

  return { blockers, reload };
}
