"use client";

import * as React from "react";

import Link from "next/link";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RotateCcwIcon } from "lucide-react";

import { FindingRetestDialog } from "@/components/finding-retest-dialog";
import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { POLL, refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { FindingRetest } from "@/lib/types";

const statusLabels = {
  pending: t("Waiting to start"),
  running: t("Retesting"),
  completed: t("Completed"),
  failed: t("Retest failed"),
  stopped: t("Stopped"),
};
const verdictLabels = { reproduced: t("Still reproducible"), fixed: t("Fixed"), inconclusive: t("Inconclusive") };

function active(r: FindingRetest) {
  return r.status === "pending" || r.status === "running";
}

function statusText(r: FindingRetest) {
  if (r.status === "completed" && r.verdict) return verdictLabels[r.verdict];
  return r.waits_for?.length ? t("Waiting for your approval") : statusLabels[r.status];
}

/** What a running retest stands still for, with the way to the page that decides it. */
export function RetestWaits({ waitsFor }: { waitsFor?: string[] }) {
  if (!waitsFor?.length) return null;
  return (
    <p className="flex flex-wrap items-center gap-2 break-words text-sm">
      {t("Waits for your approval of {what}", { what: waitsFor.join(", ") })}
      <Button asChild variant="outline" size="sm">
        <Link href="/system/intercept">{t("Open approvals")}</Link>
      </Button>
    </p>
  );
}

export function FindingRetestPanel({
  findingId,
  findingName,
  readOnly = false,
  onCompleted,
}: {
  findingId: string;
  findingName?: string;
  readOnly?: boolean;
  onCompleted?: () => void;
}) {
  const [open, setOpen] = React.useState(false);
  const queryClient = useQueryClient();
  const retestsKey = queryKeys.findingRetests(findingId);
  const retests = useQuery({
    queryKey: retestsKey,
    queryFn: () => api.findingRetests(findingId),
    refetchInterval: (query) => (query.state.status !== "error" && query.state.data?.some(active) ? 3000 : false),
    ...POLL,
  });
  const items = retests.data ?? null;
  const error = retests.isError ? retests.error.message : "";
  const watching = React.useRef(new Set<number>());
  React.useEffect(() => {
    if (!items) return;
    let completed = false;
    for (const item of items) {
      if (active(item)) watching.current.add(item.id);
      else if (watching.current.delete(item.id)) completed = true;
    }
    if (completed) onCompleted?.();
  }, [items, onCompleted]);

  const running = items?.find(active);

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1.5">
          <CardTitle>{t("Vulnerability retest")}</CardTitle>
          <CardDescription>
            {t("Verifies the current state in a separate session, keeping each retest's verdict and evidence.")}
          </CardDescription>
        </div>
        {running?.conversation_id != null ? (
          <Button asChild variant="outline" size="sm">
            <Link href={`/chat?c=${running.conversation_id}`} title={t("View the running retest session")}>
              <Spinner data-icon="inline-start" aria-hidden="true" />
              {statusText(running)}
            </Link>
          </Button>
        ) : null}
        {!running && !readOnly ? (
          <Button size="sm" onClick={() => setOpen(true)} disabled={items === null || !!error}>
            <RotateCcwIcon data-icon="inline-start" />
            {t("Start retest")}
          </Button>
        ) : null}
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>
              {t("Failed to load retest records: {error}", { error })}
              <Button variant="outline" size="sm" onClick={() => void retests.refetch()}>
                {t("Retry")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}
        {!error && items === null ? <Skeleton className="h-16 w-full" /> : null}
        {!error && items?.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No retest records")}</EmptyTitle>
              <EmptyDescription>
                {t("Once the fix is deployed, start a retest to compare new and old evidence.")}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : null}
        {!error && items
          ? items.map((item) => (
              <div key={item.id} className="flex min-w-0 flex-col gap-2 rounded-lg border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    variant={item.status === "completed" && item.verdict === "reproduced" ? "destructive" : "secondary"}
                  >
                    {statusText(item)}
                  </Badge>
                  <span className="text-muted-foreground text-xs">
                    #{item.id} · {new Date(item.created_at).toLocaleString(intlLocale)}
                  </span>
                  {item.conversation_id != null ? (
                    <Button asChild variant="ghost" size="sm" className="ms-auto">
                      <Link href={`/chat?c=${item.conversation_id}`}>{t("View session")}</Link>
                    </Button>
                  ) : (
                    <span className="text-muted-foreground text-xs">{t("Conversation deleted")}</span>
                  )}
                </div>
                <RetestWaits waitsFor={item.waits_for} />
                {item.status === "completed" && item.summary ? (
                  <p className="whitespace-pre-wrap break-words text-sm">{item.summary}</p>
                ) : null}
                {item.error ? (
                  <p className="whitespace-pre-wrap break-words text-destructive text-sm">{item.error}</p>
                ) : null}
                {item.notes ? (
                  <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs">
                    {t("Notes: {notes}", { notes: item.notes })}
                  </p>
                ) : null}
                {item.status === "completed" && item.evidence ? (
                  <details className="min-w-0">
                    <summary className="cursor-pointer text-sm">{t("Retest evidence")}</summary>
                    <div className="mt-3 overflow-x-auto">
                      <Markdown text={item.evidence} />
                    </div>
                  </details>
                ) : null}
              </div>
            ))
          : null}
      </CardContent>
      {open ? (
        <FindingRetestDialog
          findingId={findingId}
          findingName={findingName}
          onClose={() => setOpen(false)}
          onStarted={async (retest) => {
            watching.current.add(retest.id);
            await queryClient.cancelQueries({ queryKey: retestsKey });
            void writeQueryData<FindingRetest[]>(queryClient, retestsKey, (rows = []) => [
              retest,
              ...rows.filter((item) => item.id !== retest.id),
            ]);
            void refreshQueries(queryClient, { queryKey: retestsKey });
          }}
        />
      ) : null}
    </Card>
  );
}
