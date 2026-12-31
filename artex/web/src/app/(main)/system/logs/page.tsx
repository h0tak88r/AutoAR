"use client";

import * as React from "react";

import { toast } from "sonner";

import { ScrollToEndArea } from "@/components/scroll-to-bottom-button";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { openSSE } from "@/lib/api";
import { apiFetch, errorMessage } from "@/lib/api-fetch";
import { MOCK } from "@/lib/mock/enabled";
import type { LogLine } from "@/lib/types";
import { cn } from "@/lib/utils";

import { HISTORY_LINES_MAX, initialLogsPageState, logsPageReducer } from "./_state/logs-page.reducer";

const HISTORY_PAGE_SIZE = 200;
const LIVE_BATCH_SIZE = 200;
const LIVE_BATCH_MS = 40;

// Mock demo: no backend SSE, so stuff in a few sample log lines.
const MOCK_LOGS: LogLine[] = [
  {
    seq: 1,
    ts: "2026-11-14T03:55:00Z",
    level: "info",
    tag: "engine",
    text: "ARTEX v0.6.0 backend listening on :8787 (workers=3)",
  },
  {
    seq: 2,
    ts: "2026-11-14T03:55:01Z",
    level: "info",
    tag: "config",
    text: "LLM configured from DB: anthropic / claude-opus-4-8",
  },
  {
    seq: 3,
    ts: "2026-11-14T03:56:10Z",
    level: "info",
    tag: "planner",
    text: "task t-acme-web: planning round 3, generated intent i-4",
  },
  {
    seq: 4,
    ts: "2026-11-14T03:57:00Z",
    level: "warn",
    tag: "guard",
    text: "block bash: target out of bounds, out.evil.example is not in scope",
  },
  {
    seq: 5,
    ts: "2026-11-14T03:57:30Z",
    level: "info",
    tag: "work#1",
    text: "report_finding: Default Credentials (high) saved to database",
  },
  {
    seq: 6,
    ts: "2026-11-14T03:58:20Z",
    level: "error",
    tag: "work#3",
    text: "intercept: mysqldump matched a destructive rule, awaiting manual approval",
  },
];

const levelTone: Record<LogLine["level"], string> = {
  info: "text-foreground/80",
  warn: "text-amber-600 dark:text-amber-400",
  error: "text-red-600 dark:text-red-400",
};
const levelDot: Record<LogLine["level"], string> = {
  info: "bg-muted-foreground/40",
  warn: "bg-amber-500",
  error: "bg-red-500",
};

function fmtTime(ts: string) {
  const d = new Date(ts);
  if (isNaN(d.getTime())) return "";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export default function LogsPage() {
  const [state, dispatch] = React.useReducer(logsPageReducer, initialLogsPageState);
  const { lines, paused, beforeId, hasMore } = state;
  const { q, level } = state.filters;
  const loadingHistory = state.requests.history.pending;
  const pausedRef = React.useRef(false);
  pausedRef.current = paused;
  const pending = React.useRef<LogLine[]>([]);
  const historyRequest = React.useRef<AbortController | null>(null);

  // Live tail via SSE. on connect, replays whatever is in the ring (includes
  // DB-restored history from the last 100 rows written before restart).
  React.useEffect(() => {
    if (MOCK) {
      dispatch({ type: "linesReplaced", lines: MOCK_LOGS });
      return;
    }
    const es = openSSE("/api/logs/stream?since=0");
    // Bound the queue even when a background tab throttles timers.
    let timer: ReturnType<typeof setTimeout> | undefined;
    function flush() {
      clearTimeout(timer);
      timer = undefined;
      const batch = pending.current;
      pending.current = [];
      if (batch.length) dispatch({ type: "linesReceived", lines: batch });
    }
    es.onmessage = (e) => {
      if (pausedRef.current) return;
      try {
        const l = JSON.parse(e.data) as LogLine;
        pending.current.push(l);
        if (pending.current.length >= LIVE_BATCH_SIZE) flush();
        else timer ??= setTimeout(flush, LIVE_BATCH_MS);
      } catch {
        /* ignore malformed frame */
      }
    };
    return () => {
      es.close();
      clearTimeout(timer);
      pending.current = [];
      historyRequest.current?.abort();
    };
  }, []);

  function clearLogs() {
    pending.current = [];
    historyRequest.current?.abort();
    historyRequest.current = null;
    dispatch({ type: "cleared" });
  }

  async function loadOlderHistory() {
    if (!hasMore || historyRequest.current) return;
    const request = new AbortController();
    historyRequest.current = request;
    dispatch({ type: "request/started", key: "history" });
    try {
      const limit = Math.min(HISTORY_PAGE_SIZE, HISTORY_LINES_MAX - lines.length);
      const res = await apiFetch(`/logs/history?before=${beforeId}&limit=${limit}`, { signal: request.signal });
      if (!res.ok) throw new Error(await errorMessage(res, `${t("Failed to load")} (HTTP ${res.status})`));
      const data = (await res.json()) as { items: LogLine[]; has_more: boolean };
      if (request.signal.aborted) return;
      dispatch({ type: "olderLoaded", items: data.items ?? [], hasMore: data.has_more ?? false });
    } catch (reason) {
      if (request.signal.aborted) return;
      // A 403 ForbiddenError carries the server message; a network failure carries its own.
      toast.error((reason as Error)?.message ?? String(reason));
    } finally {
      if (historyRequest.current === request) {
        historyRequest.current = null;
        dispatch({ type: "request/finished", key: "history" });
      }
    }
  }

  const filtered = React.useMemo(() => {
    const needle = q.trim().toLowerCase();
    return lines.filter(
      (l) =>
        (level === "all" || l.level === level) &&
        (!needle || l.text.toLowerCase().includes(needle) || l.tag.toLowerCase().includes(needle)),
    );
  }, [lines, q, level]);

  const counts = React.useMemo(() => {
    let warn = 0,
      error = 0;
    for (const l of lines) {
      if (l.level === "warn") warn++;
      else if (l.level === "error") error++;
    }
    return { warn, error, total: lines.length };
  }, [lines]);

  return (
    <div className="flex flex-1 flex-col gap-3">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t("System logs")}</h1>
        <p className="text-muted-foreground text-sm">
          {t("Live backend log stream (planner / worker / database / traffic …)")}
        </p>
      </div>
      <div className="flex flex-1 flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            aria-label={t("Filter (text / tag)…")}
            placeholder={t("Filter (text / tag)…")}
            value={q}
            onChange={(e) => dispatch({ type: "queryChanged", q: e.target.value })}
            className="h-8 max-w-xs"
          />
          <div className="flex gap-1">
            {(["all", "info", "warn", "error"] as const).map((lv) => (
              <Button
                key={lv}
                size="sm"
                variant={level === lv ? "default" : "outline"}
                className="h-8"
                aria-pressed={level === lv}
                onClick={() => dispatch({ type: "levelChanged", level: lv })}
              >
                {lv === "all" ? t("All") : t(lv)}
              </Button>
            ))}
          </div>
          <Button
            size="sm"
            variant={paused ? "default" : "outline"}
            className="h-8"
            aria-pressed={paused}
            aria-label={t("Pause")}
            onClick={() => dispatch({ type: "pauseToggled" })}
          >
            {t("Pause")}
          </Button>
          <Button size="sm" variant="outline" className="h-8" aria-label={t("Clear logs")} onClick={clearLogs}>
            {t("Clear")}
          </Button>
          <span className="ms-auto text-xs text-muted-foreground">
            {t("{count} lines", { count: counts.total })} ·{" "}
            <span className="text-amber-600 dark:text-amber-400">{t("{count} warnings", { count: counts.warn })}</span>{" "}
            · <span className="text-red-600 dark:text-red-400">{t("{count} errors", { count: counts.error })}</span>
          </span>
        </div>

        <ScrollToEndArea
          autoScroll={!paused}
          contentKey={filtered}
          className="h-[calc(100vh-14rem)] rounded-lg border bg-card"
          viewportClassName="p-2 font-mono text-xs leading-relaxed"
        >
          {hasMore && (
            <div className="flex justify-center py-2">
              <Button
                size="sm"
                variant="outline"
                className="h-7 text-xs"
                disabled={loadingHistory}
                onClick={loadOlderHistory}
              >
                {loadingHistory ? t("Loading…") : t("Load older logs")}
              </Button>
            </div>
          )}
          {filtered.length === 0 ? (
            <p className="py-10 text-center text-muted-foreground">{t("No logs yet.")}</p>
          ) : (
            filtered.map((l) => {
              const body =
                l.tag && l.text.startsWith("[" + l.tag + "]") ? l.text.slice(l.tag.length + 2).trimStart() : l.text;
              return (
                <div key={l.seq} className="flex items-start gap-2 px-1 py-0.5 hover:bg-muted/40">
                  <span className={cn("mt-1.5 size-1.5 shrink-0 rounded-full", levelDot[l.level])} />
                  <span className="shrink-0 tabular-nums text-muted-foreground">{fmtTime(l.ts)}</span>
                  {l.tag && (
                    <span className="shrink-0 rounded bg-muted px-1 text-[10px] text-foreground/70">{l.tag}</span>
                  )}
                  <span className={cn("min-w-0 whitespace-pre-wrap break-words", levelTone[l.level])}>{body}</span>
                </div>
              );
            })
          )}
        </ScrollToEndArea>
      </div>
    </div>
  );
}
