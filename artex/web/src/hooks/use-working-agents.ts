"use client";

import * as React from "react";

import { create } from "zustand";

import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { TaskStatus, WorkerQuestion, WorkingAgents } from "@/lib/types";

const BUSY_MS = 3_000;
const IDLE_MS = 20_000; // someone can still chat with the main agent of a paused or finished task

const NO_QUESTIONS: readonly WorkerQuestion[] = [];

// What each hunt asks a person, from its newest answer. The strip of agents points to the band
// on top of the page: they ask at their own times, but both show this, so they change together.
export const useQuestionStore = create<Record<string, readonly WorkerQuestion[]>>(() => ({}));

export const useOpenQuestions = (taskId: string) => useQuestionStore((all) => all[taskId] ?? NO_QUESTIONS);

// askWorkingAgents gets who works on a task and what it asks a person.
export async function askWorkingAgents(taskId: string): Promise<WorkingAgents> {
  const answer = await api.workingAgents(taskId);
  const now = answer.questions ?? NO_QUESTIONS;
  useQuestionStore.setState((all) => (JSON.stringify(all[taskId]) === JSON.stringify(now) ? all : { [taskId]: now }));
  return answer;
}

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
        const next = await askWorkingAgents(taskId);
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
