"use client";

import * as React from "react";

import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { TaskStatus, WorkingAgents } from "@/lib/types";

const BUSY_MS = 3_000;
const IDLE_MS = 20_000; // someone can still chat with the main agent of a paused or finished task

// useWorkingAgents polls who works on a task. It keeps the last good answer when a
// poll fails; stale tells that the latest polls did. taskStatus is the status the page
// knows: a change (pause, resume) asks again at once.
export function useWorkingAgents(
  taskId: string,
  taskStatus: TaskStatus,
): { answer: WorkingAgents | undefined; stale: boolean } {
  const [state, setState] = React.useState<{ taskId: string; answer?: WorkingAgents; misses: number }>({
    taskId,
    misses: 0,
  });
  const answer = state.taskId === taskId ? state.answer : undefined;
  const busy = taskStatus === "running" || answer?.status === "running" || Boolean(answer?.agents.length);

  // biome-ignore lint/correctness/useExhaustiveDependencies: taskStatus is the explicit reload trigger.
  React.useEffect(() => {
    let alive = true;
    let asking = false;
    const load = async () => {
      if (asking) return;
      asking = true;
      try {
        const next = await api.workingAgents(taskId);
        if (alive) setState({ taskId, answer: next, misses: 0 });
      } catch {
        if (alive) {
          setState((cur) => (cur.taskId === taskId ? { ...cur, misses: cur.misses + 1 } : { taskId, misses: 1 }));
        }
      } finally {
        asking = false;
      }
    };
    void load();
    const stopPolling = setVisibleInterval(load, busy ? BUSY_MS : IDLE_MS);
    return () => {
      alive = false;
      stopPolling();
    };
  }, [taskId, taskStatus, busy]);

  return { answer, stale: state.taskId === taskId && state.misses > 1 };
}
