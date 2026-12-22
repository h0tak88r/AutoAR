"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";
import {
  ArrowDownToLineIcon,
  ArrowUpToLineIcon,
  BookOpenIcon,
  CodeIcon,
  DownloadIcon,
  FileTextIcon,
  ListTreeIcon,
  RefreshCwIcon,
} from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

const ReportMarkdown = React.memo(Markdown);

type Section = { title: string; level: number; index: number };

function ReportContents({
  sections,
  active,
  jump,
}: {
  sections: Section[];
  active: number;
  jump: (index: number) => void;
}) {
  const [search, setSearch] = React.useState("");
  const list = React.useRef<HTMLDivElement>(null);
  const query = sections.length > 8 ? search.trim().toLowerCase() : "";
  const visible = query ? sections.filter(({ title }) => title.toLowerCase().includes(query)) : sections;

  // Keep the current entry in view without scrolling the surrounding task page.
  React.useEffect(() => {
    const pane = list.current;
    const item = pane?.querySelector<HTMLElement>(`[data-section="${active}"]`);
    if (!pane || !item || query) return;
    if (item.offsetTop < pane.scrollTop) pane.scrollTop = item.offsetTop;
    else if (item.offsetTop + item.offsetHeight > pane.scrollTop + pane.clientHeight) {
      pane.scrollTop = item.offsetTop + item.offsetHeight - pane.clientHeight;
    }
  }, [active, query]);

  return (
    <nav
      aria-label={t("Table of contents")}
      className="flex @3xl:h-(--reader-height) @3xl:w-60 min-w-0 @3xl:shrink-0 flex-col gap-2 @3xl:border-e border-b @3xl:border-b-0 bg-muted/25 p-3"
    >
      <div className="@3xl:flex hidden items-center gap-2 px-2 py-1 font-medium text-muted-foreground text-xs">
        <ListTreeIcon className="size-4" /> {t("Table of contents")}
      </div>
      {sections.length > 8 && (
        <Input
          type="search"
          className="@3xl:block hidden h-8 bg-background"
          placeholder={t("Search")}
          aria-label={t("Search")}
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
      )}
      <div ref={list} className="relative @3xl:block hidden min-h-0 space-y-0.5 overflow-y-auto">
        {visible.map(({ index, title, level }) => (
          <button
            type="button"
            key={index}
            data-section={index}
            aria-current={index === active ? "location" : undefined}
            title={title}
            className={cn(
              "block w-full rounded-md border-transparent border-s-2 px-2 py-1.5 text-start text-[0.8125rem] hover:bg-muted focus-visible:outline-2 focus-visible:outline-ring focus-visible:-outline-offset-2",
              level <= 3 ? "font-medium" : "text-muted-foreground text-xs",
              level === 3 && "ps-4",
              level >= 4 && "ps-7",
              index === active && "border-primary bg-primary/10 font-medium text-primary",
            )}
            onClick={() => jump(index)}
          >
            <span className="line-clamp-3 [overflow-wrap:anywhere]">{title}</span>
          </button>
        ))}
        {!visible.length && <p className="p-2 text-muted-foreground text-xs">{t("No results found.")}</p>}
      </div>
      <NativeSelect
        aria-label={t("Table of contents")}
        className="@3xl:hidden w-full min-w-0"
        value={active}
        onChange={(event) => jump(Number(event.target.value))}
      >
        <option value={-1} disabled>
          {t("Table of contents")}
        </option>
        {sections.map(({ index, title, level }) => (
          <option value={index} key={index}>
            {"· ".repeat(Math.max(0, level - 2))}
            {title}
          </option>
        ))}
      </NativeSelect>
    </nav>
  );
}

function ReportReader({ report, viewport }: { report: string; viewport: React.RefObject<HTMLElement | null> }) {
  const headings = React.useRef<HTMLElement[]>([]);
  const [sections, setSections] = React.useState<Section[]>([]);
  const [active, setActive] = React.useState(-1);

  const trackSection = React.useCallback(() => {
    const pane = viewport.current;
    if (!pane) return;
    const items = headings.current;
    const end = pane.scrollHeight - pane.clientHeight;
    if (end > 0 && pane.scrollTop >= end - 1) {
      // More than one short section can share the last screen.
      setActive((current) =>
        current >= 0 && items[current]?.offsetTop >= pane.scrollTop ? current : items.length - 1,
      );
      return;
    }
    let low = 0;
    let high = items.length;
    while (low < high) {
      const mid = Math.floor((low + high) / 2);
      if (items[mid].offsetTop <= pane.scrollTop + 28) low = mid + 1;
      else high = mid;
    }
    setActive(low - 1);
  }, [viewport]);

  // Index the rendered document. This preserves reference links, code fences,
  // preambles and duplicate headings, including in older free-form reports.
  // biome-ignore lint/correctness/useExhaustiveDependencies: rebuild the outline after Markdown changes.
  React.useLayoutEffect(() => {
    const pane = viewport.current;
    if (!pane) return;
    const nodes = pane.querySelectorAll<HTMLElement>(":scope > div > :is(h1,h2,h3,h4,h5,h6)");
    headings.current = Array.from(nodes).filter((node) => node.textContent?.trim());
    setSections(
      headings.current.map((node, index) => ({
        index,
        title: node.textContent?.trim() ?? "",
        level: Number(node.tagName[1]),
      })),
    );
    trackSection();
  }, [report, trackSection, viewport]);

  function jump(index: number) {
    const pane = viewport.current;
    const target = headings.current[index];
    if (!pane || !target) return;
    pane.scrollTop = target.offsetTop - 16;
    setActive(index);
    target.tabIndex = -1;
    target.focus({ preventScroll: true });
  }

  return (
    <div className="flex min-w-0 @3xl:flex-row flex-col">
      {sections.length > 1 && <ReportContents sections={sections} active={active} jump={jump} />}
      <article
        ref={viewport}
        aria-label={t("Report")}
        onScroll={trackSection}
        className={cn(
          "relative h-(--reader-height) min-w-0 @3xl:flex-1 overflow-auto @3xl:px-8 px-4 py-5 [overflow-wrap:anywhere]",
          "[&>div]:mx-auto [&>div]:max-w-[84ch] [&>div]:space-y-3 [&_li]:leading-relaxed",
          "[&_h1]:font-semibold [&_h1]:text-xl [&_h1]:tracking-tight",
          "[&_h2]:mt-7 [&_h2]:border-b [&_h2]:pb-2 [&_h2]:font-semibold [&_h2]:text-lg",
          "[&_h3]:mt-5 [&_h3]:font-semibold [&_h3]:text-base [&_h4]:mt-4 [&_h4]:font-semibold",
          "[&_hr]:my-6 [&_pre]:p-4 [&_td]:py-1.5 [&_th]:py-2",
        )}
      >
        <ReportMarkdown text={report} semanticHeadings />
      </article>
    </div>
  );
}

function downloadReport(taskId: string, report: string) {
  const url = URL.createObjectURL(new Blob([report], { type: "text/markdown;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `report-${taskId}.md`;
  link.click();
  URL.revokeObjectURL(url);
}

export function ReportTab({ taskId }: { taskId: string }) {
  const viewport = React.useRef<HTMLElement>(null);
  const {
    data: report = "",
    isFetching,
    isError,
    refetch,
  } = useQuery({
    queryKey: ["taskReport", taskId],
    queryFn: () => api.report(taskId),
    gcTime: 0,
  });
  const [raw, setRaw] = React.useState(false);
  const toggleLabel = raw ? t("Preview") : t("View source");
  const available = !!report.trim();
  const refreshLabel = isError ? t("Retry") : t("Refresh");

  return (
    <Card className="@container min-w-0 gap-0 py-0 [--reader-height:clamp(20rem,calc(100dvh-var(--task-header-h,10rem)-10rem),70dvh)]">
      <CardHeader className="flex flex-wrap items-center justify-between gap-3 border-b py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4 shrink-0" /> {t("Penetration test report (Markdown)")}
        </CardTitle>
        <div className="flex flex-wrap items-center gap-1">
          {available && (
            <>
              <Button
                size="icon-sm"
                variant="ghost"
                title={t("Back to top")}
                aria-label={t("Back to top")}
                onClick={() => viewport.current?.scrollTo({ top: 0 })}
              >
                <ArrowUpToLineIcon />
              </Button>
              <Button
                size="icon-sm"
                variant="ghost"
                title={t("Scroll to end")}
                aria-label={t("Scroll to end")}
                onClick={() => viewport.current?.scrollTo({ top: viewport.current.scrollHeight })}
              >
                <ArrowDownToLineIcon />
              </Button>
            </>
          )}
          <Button
            size="icon-sm"
            variant="ghost"
            title={refreshLabel}
            aria-label={refreshLabel}
            disabled={isFetching}
            onClick={() => void refetch()}
          >
            {isFetching ? <Spinner /> : <RefreshCwIcon />}
          </Button>
          {available && (
            <>
              <Button
                size="sm"
                variant="ghost"
                title={toggleLabel}
                aria-label={toggleLabel}
                onClick={() => setRaw(!raw)}
              >
                {raw ? <BookOpenIcon /> : <CodeIcon />}
                <span className="@3xl:inline hidden">{toggleLabel}</span>
              </Button>
              <CopyButton text={report} successMessage={t("Markdown copied")} />
              <Button size="sm" aria-label={`${t("Download")} .md`} onClick={() => downloadReport(taskId, report)}>
                <DownloadIcon /> <span className="@sm:inline hidden">{t("Download")}</span> .md
              </Button>
            </>
          )}
        </div>
      </CardHeader>
      {isError && (
        <p role="alert" className="border-b bg-destructive/5 px-4 py-3 text-destructive text-sm">
          {available ? t("Refresh failed. Showing the previous report.") : t("Could not load the report.")}
        </p>
      )}
      {available && !raw && <ReportReader key={taskId} report={report} viewport={viewport} />}
      {available && raw && (
        <article ref={viewport} aria-label={t("Source")} className="h-(--reader-height) overflow-auto bg-muted/25 p-4">
          <pre className="whitespace-pre-wrap font-mono text-xs leading-relaxed [overflow-wrap:anywhere]">{report}</pre>
        </article>
      )}
      {!available && !isError && (
        <div
          role="status"
          className="flex flex-col items-center justify-center gap-2 py-16 text-muted-foreground text-sm"
        >
          <FileTextIcon className="size-8 opacity-40" />
          {isFetching ? t("Loading…") : t("No report yet")}
        </div>
      )}
    </Card>
  );
}
