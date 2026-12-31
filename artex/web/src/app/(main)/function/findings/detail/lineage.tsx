"use client";

import { useQuery } from "@tanstack/react-query";

import { ExplorationGraph } from "@/components/exploration-graph";
import { ReadErrorNotice } from "@/components/read-error-notice";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";
import type { Edge, TaskNode } from "@/lib/types";

const NO_NODES: TaskNode[] = [];
const NO_EDGES: Edge[] = [];

// FindingLineageView renders the exploration sub-graph from the task's initial
// node down to this finding's node — the same exploration graph canvas as the task graph,
// scoped to just this finding's lineage.
export function FindingLineageView({ findingId }: { findingId: string }) {
  const lineageQuery = useQuery({
    queryKey: queryKeys.findingLineage(findingId),
    queryFn: () => api.findingLineage(findingId),
  });
  const nodes = lineageQuery.data?.nodes ?? NO_NODES;
  const edges = lineageQuery.data?.edges ?? NO_EDGES;
  const loaded = !lineageQuery.isPending;

  const readError = lineageQuery.isError && (
    <div className="p-6">
      <ReadErrorNotice error={lineageQuery.error} onRetry={() => void lineageQuery.refetch()} />
    </div>
  );

  if (readError && nodes.length === 0) return readError;

  if (loaded && nodes.length === 0) {
    return (
      <p className="text-muted-foreground p-6 text-sm">
        {t(
          "No lineage to display (this vulnerability is not linked to an exploration node, or its AutoAi run has been deleted).",
        )}
      </p>
    );
  }

  return (
    <>
      {readError}
      <ExplorationGraph
        nodes={nodes}
        edges={edges}
        className="h-[68vh]"
        emptyHint={loaded ? t("No lineage") : t("Loading…")}
      />
    </>
  );
}
