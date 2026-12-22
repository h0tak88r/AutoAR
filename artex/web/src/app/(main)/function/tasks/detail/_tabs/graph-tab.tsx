"use client";

import * as React from "react";

import { ExplorationGraph, type GraphFocus } from "@/components/exploration-graph";
import { Card, CardContent } from "@/components/ui/card";
import { useOpenQuestions, useWorkingAgents } from "@/hooks/use-working-agents";
import { crewKey, type IntentWorker, idleState, intentWorkers } from "@/lib/agents-at-work";
import { api } from "@/lib/api";
import { updateQuery } from "@/lib/navigation";
import { setVisibleInterval } from "@/lib/polling";
import type { Edge, TaskNode, TaskPlanning, TaskStatus } from "@/lib/types";

import { AgentsStrip } from "../_components/agents-strip";

const NO_NODES: TaskNode[] = [];

const openSession = (session: string) => updateQuery({ tab: "sessions", session });

export function GraphTab({
  taskId,
  status,
  chainExhausted,
  planning,
}: {
  taskId: string;
  status: TaskStatus;
  chainExhausted: boolean;
  planning: TaskPlanning | null;
}) {
  const [nodes, setNodes] = React.useState<TaskNode[]>();
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [focus, setFocus] = React.useState<GraphFocus>();
  // Signature of the previous graph data: polling skips setState on identical data to avoid
  // rebuilding the whole graph (so dragging is not jarred by the 20s poll). Only render-affecting fields count.
  const sigRef = React.useRef("");
  const loadRef = React.useRef<() => void>(undefined);

  const { answer, stale } = useWorkingAgents(taskId, status);
  const questions = useOpenQuestions(taskId);
  const [workers, setWorkers] = React.useState<ReadonlyMap<string, IntentWorker>>(new Map());
  React.useEffect(() => setWorkers((prev) => intentWorkers(answer?.agents ?? [], prev)), [answer]);

  React.useEffect(() => {
    let cancelled = false;
    let newest = 0; // an answer that arrives after a later one is old
    let asked = 0;
    sigRef.current = ""; // task switch: force the next refresh
    const load = () => {
      const request = ++asked;
      return api
        .explorationGraph(taskId)
        .then((g) => {
          if (cancelled || request < newest) return;
          newest = request;
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          const sig = JSON.stringify([
            ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload]),
            es.map((e) => [e.src, e.dst, e.rel]),
          ]);
          if (sig === sigRef.current) return; // unchanged → do not rebuild
          sigRef.current = sig;
          setNodes(ns);
          setEdges(es);
        })
        .catch(() => {
          /* keep last good data */
        });
    };
    loadRef.current = load;
    void load();
    const stopPolling = setVisibleInterval(load, 20000);
    return () => {
      cancelled = true;
      stopPolling();
    };
  }, [taskId]);

  // An agent that starts or stops has changed the graph: do not wait for the next poll.
  const crew = answer && crewKey(answer.agents);
  const crewRef = React.useRef<string>(undefined);
  React.useEffect(() => {
    if (crew === undefined) return;
    if (crewRef.current !== undefined && crewRef.current !== crew) loadRef.current?.();
    crewRef.current = crew;
  }, [crew]);

  const locate = (id: string) => {
    setFocus({ id, at: Date.now() });
    if (!nodes?.some((n) => n.id === id)) loadRef.current?.();
  };

  return (
    // The rem are the bar on top of the page (2.25rem) and the content's padding.
    <div className="flex h-[calc(100svh-var(--task-header-h,7.5rem)-4.25rem)] min-h-[32rem] flex-col gap-3 lg:h-[calc(100svh-var(--task-header-h,7.5rem)-5.25rem)]">
      <AgentsStrip
        answer={answer}
        stale={stale}
        taskStatus={status}
        idle={idleState({
          planning,
          chainExhausted,
          starting: nodes !== undefined && !nodes.some((n) => n.type === "intent"),
          questions,
          answer,
        })}
        onLocate={locate}
        onOpenSession={openSession}
      />
      <Card className="min-h-0 flex-1 py-0">
        <CardContent className="h-full p-0">
          <ExplorationGraph
            nodes={nodes ?? NO_NODES}
            edges={edges}
            taskId={taskId}
            workers={workers}
            focus={focus}
            className="h-full"
          />
        </CardContent>
      </Card>
    </div>
  );
}
