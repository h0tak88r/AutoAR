"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { intlLocale, t } from "@/i18n";
import { http } from "@/lib/api";
import type { DreamerPage } from "@/lib/dreamer";
import { setVisibleInterval } from "@/lib/polling";

export function DreamerFacts({ taskId, live }: { taskId: string; live: boolean }) {
  // Keyed by task at the call site: neither a stale page nor a late response can
  // be rendered under a different task's heading.
  const [before, setBefore] = React.useState("");
  const [page, setPage] = React.useState<DreamerPage | null>(null);
  const [error, setError] = React.useState(false);
  const [reload, setReload] = React.useState(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: reload is an explicit retry signal.
  React.useEffect(() => {
    const controller = new AbortController();
    let busy = false;
    const load = async () => {
      if (busy) return;
      busy = true;
      try {
        const result = await http<DreamerPage>(
          `/tasks/${encodeURIComponent(taskId)}/dreamer/candidates?before=${encodeURIComponent(before)}`,
          { signal: controller.signal },
        );
        if (!controller.signal.aborted) {
          setPage(result);
          setError(false);
        }
      } catch {
        if (!controller.signal.aborted) setError(true);
      } finally {
        busy = false;
      }
    };
    void load();
    const stop = live && !before ? setVisibleInterval(load, 20000) : null;
    return () => {
      controller.abort();
      stop?.();
    };
  }, [taskId, before, live, reload]);

  return (
    <section
      className="space-y-3 border-b px-4 py-3"
      data-testid="dreamer-facts"
      aria-label={t("Brainstormer candidates")}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium text-sm">{t("Brainstormer candidates")}</h3>
        <Button
          size="sm"
          variant="ghost"
          onClick={() => {
            if (before) {
              setPage(null);
              setError(false);
            }
            setBefore("");
            setReload((n) => n + 1);
          }}
        >
          {t("Reload")}
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        {t(
          "When enabled, Brainstormer automatically adds new candidates to this hunt as unverified facts or open intents. Turning it off leaves existing candidates and hunt records in place.",
        )}
      </p>
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {t("Could not load Brainstormer candidates. Reload to retry.")}
        </p>
      )}
      {!page && !error && <p className="text-xs">{t("Loading…")}</p>}
      {page?.items.length === 0 && (
        <p className="text-xs text-muted-foreground">{t("No Brainstormer candidates yet.")}</p>
      )}
      {page?.items.map((batch) => (
        <div key={batch.id} className="space-y-2">
          <p className="text-xs text-muted-foreground">
            Brainstormer #{batch.id} · {new Date(batch.created_at).toLocaleString(intlLocale)}
          </p>
          {batch.proposals.map((proposal, index) => (
            <details key={`${batch.id}-${index}`} className="rounded-md border p-3">
              <summary className="cursor-pointer break-words text-sm">
                <span className="mr-2 rounded bg-muted px-1.5 text-xs">
                  {proposal.kind === "relation"
                    ? t("Inferred connection")
                    : proposal.kind === "candidate_fact"
                      ? t("Recovered observation")
                      : t("Information gap")}
                </span>
                {proposal.text}
              </summary>
              {proposal.record_id && (
                <p className="mt-2 text-xs text-muted-foreground">
                  {t("Node")} #{proposal.record_id}
                </p>
              )}
              {proposal.kind === "relation" && (
                <p className="mt-2 break-words text-xs">
                  #{proposal.from_fact_id} → #{proposal.to_fact_id} · {proposal.relation}
                </p>
              )}
              <h4 className="mt-3 text-xs font-medium">{t("Source snapshots")}</h4>
              {proposal.evidence.map((evidence, i) => {
                const source = batch.sources.find((s) => s.kind === evidence.kind && s.id === evidence.id);
                return (
                  <div
                    key={`${evidence.kind}-${evidence.id}-${i}`}
                    className="mt-2 min-w-0 space-y-1 border-l-2 pl-3 text-xs"
                  >
                    <p>
                      {evidence.kind === "fact" ? t("Fact") : t("Activity")} #{evidence.id} · {source?.origin}
                    </p>
                    {source?.recorded_at && (
                      <p className="text-muted-foreground">{new Date(source.recorded_at).toLocaleString(intlLocale)}</p>
                    )}
                    <blockquote className="whitespace-pre-wrap break-words">{evidence.quote}</blockquote>
                    <details>
                      <summary className="cursor-pointer text-muted-foreground">{t("Original excerpt")}</summary>
                      <p className="mt-1 whitespace-pre-wrap break-words">{source?.text ?? t("Source unavailable")}</p>
                    </details>
                  </div>
                );
              })}
            </details>
          ))}
        </div>
      ))}
      {page?.next_before && (
        <Button
          size="sm"
          variant="outline"
          onClick={() => {
            setBefore(page.next_before);
            setPage(null);
            setError(false);
          }}
        >
          {t("Older candidates")}
        </Button>
      )}
    </section>
  );
}
