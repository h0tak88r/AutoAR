"use client";

import * as React from "react";

import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { AnsweredBlocker, Blocker } from "@/lib/types";

// useBlockers polls what waits for a person in a hunt. It keeps the last good answer when a
// poll fails, and an older poll does not bring back what was just answered.
export function useBlockers(taskId: string): {
  blockers: Blocker[];
  answered: AnsweredBlocker[];
  reload: () => Promise<void>;
} {
  const [blockers, setBlockers] = React.useState<Blocker[]>([]);
  const [answered, setAnswered] = React.useState<AnsweredBlocker[]>([]);
  const asked = React.useRef(0);
  const reload = React.useCallback(async () => {
    const mine = ++asked.current;
    try {
      const next = await api.taskBlockers(taskId);
      if (mine !== asked.current) return;
      setBlockers((cur) => (JSON.stringify(cur) === JSON.stringify(next.blockers) ? cur : next.blockers));
      setAnswered((cur) => (JSON.stringify(cur) === JSON.stringify(next.answered) ? cur : next.answered));
    } catch {
      // The next poll asks again.
    }
  }, [taskId]);

  React.useEffect(() => {
    setBlockers([]);
    setAnswered([]);
    void reload();
    return setVisibleInterval(reload, 10_000);
  }, [reload]);

  return { blockers, answered, reload };
}
