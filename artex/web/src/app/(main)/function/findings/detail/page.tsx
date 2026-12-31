"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeftIcon, ArrowUpRightIcon, BookOpenIcon, CodeIcon, InfoIcon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingEvidenceView } from "@/components/finding-evidence-view";
import { FindingPoCPanel } from "@/components/finding-poc-panel";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingSummary } from "@/components/finding-summary";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { ReadErrorNotice } from "@/components/read-error-notice";
import { ScrollToEndArea } from "@/components/scroll-to-bottom-button";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useQueryState } from "@/hooks/use-query-state";
import { intlLocale, t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { findingReportMarkdown } from "@/lib/finding-report";
import { findingReturnHref } from "@/lib/navigation";
import { OPENED_RECORD, refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { usePendingVariables } from "@/lib/query/use-pending";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingReportState, FindingStatus, Severity } from "@/lib/types";

import {
  FINDING_PATCH_KEY,
  FINDING_REPORT_STATES,
  FINDING_STATUSES,
  type FindingPatch,
  REPORT_STATE_META,
  ReportStateBadge,
  SEVERITIES,
  VerificationBadge,
  withPendingPatches,
} from "../_components/findings-table";
import { FindingLineageView } from "./lineage";

function fmtTime(ts: string) {
  const date = new Date(ts);
  return Number.isNaN(date.getTime()) ? t("Not recorded") : date.toLocaleString(intlLocale);
}

function ReviewField<T extends string>({
  label,
  value,
  options,
  optionLabel,
  readOnly,
  onChange,
  children,
}: {
  label: string;
  value: T;
  options: readonly T[];
  optionLabel: (value: T) => string;
  readOnly?: boolean;
  onChange: (value: T) => void;
  children: React.ReactNode;
}) {
  return (
    <div className="flex min-w-0 flex-col items-start justify-between gap-1.5 bg-card @xs:px-3 px-2 py-3">
      <dt className="text-muted-foreground text-xs">{label}</dt>
      <dd className="w-full [&>span]:whitespace-normal">
        {readOnly ? (
          children
        ) : (
          <Select value={value} onValueChange={(next) => onChange(next as T)}>
            <SelectTrigger
              size="sm"
              aria-label={`${label} · ${optionLabel(value)}`}
              className="-ms-1 w-max max-w-full gap-1 border-transparent px-1 py-1 hover:border-border hover:bg-muted data-[size=sm]:h-auto [&>span]:whitespace-normal"
            >
              {children}
            </SelectTrigger>
            <SelectContent position="popper" align="start">
              <SelectGroup>
                {options.map((option) => (
                  <SelectItem key={option} value={option}>
                    {optionLabel(option)}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        )}
      </dd>
    </div>
  );
}

function DetailedReport({ report }: { report: string }) {
  const [raw, setRaw] = React.useState(false);
  return (
    <Card className="mx-auto max-w-5xl">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold text-base">{t("Detailed report")}</h2>
        {report && (
          <Button size="sm" variant="outline" onClick={() => setRaw(!raw)}>
            {raw ? <BookOpenIcon /> : <CodeIcon />}
            {raw ? t("Preview") : t("View source")}
          </Button>
        )}
      </CardHeader>
      <CardContent>
        {report ? (
          <ScrollToEndArea key={String(raw)} contentKey={report} viewportClassName="max-h-[75dvh] border-t pt-4">
            {raw ? (
              <pre className="whitespace-pre-wrap rounded-lg bg-muted/50 p-3 font-mono text-xs leading-5">{report}</pre>
            ) : (
              <div className="[&_table]:wrap-break-word mx-auto max-w-[88ch] [&_:is(h1,h2,h3,h4,h5,h6)]:mt-5 [&_:is(h1,h2,h3,h4,h5,h6)]:font-semibold [&_blockquote]:bg-muted/40 [&_blockquote]:py-2 [&_h1]:text-lg [&_h2]:text-base [&_td]:p-2 [&_th]:p-2">
                <Markdown text={report} semanticHeadings />
              </div>
            )}
          </ScrollToEndArea>
        ) : (
          <p className="text-muted-foreground">{t("No detailed report yet.")}</p>
        )}
      </CardContent>
    </Card>
  );
}

function FindingDetailRoute() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const backHref = findingReturnHref(searchParams.get("from_task") ?? searchParams.get("context_task"));
  const contextTaskId = searchParams.get("context_task") ?? "";

  // Isolate pending reads and edits when navigating between findings or inherited task views.
  return (
    <FindingDetailInner
      key={JSON.stringify([id, contextTaskId])}
      id={id}
      contextTaskId={contextTaskId}
      backHref={backHref}
    />
  );
}

function FindingDetailInner({ id, contextTaskId, backHref }: { id: string; contextTaskId: string; backHref: string }) {
  const [tab, setTab] = useQueryState("tab", "overview", ["overview", "report", "lineage"]);

  const queryClient = useQueryClient();
  const findingKey = React.useMemo(() => queryKeys.getFinding(id, contextTaskId || undefined), [contextTaskId, id]);
  const findingQuery = useQuery({
    queryKey: findingKey,
    queryFn: () => api.getFinding(id, contextTaskId || undefined),
    enabled: !!id,
    ...OPENED_RECORD,
  });
  const missing = findingQuery.error instanceof ApiError && findingQuery.error.status === 404;
  const pendingPatches = usePendingVariables<{ finding: Finding; patch: FindingPatch }>(FINDING_PATCH_KEY);
  const finding = missing || !findingQuery.data ? null : withPendingPatches(findingQuery.data, pendingPatches);
  const loaded = !id || !findingQuery.isPending;
  const resolvedPoCId = finding?.finding_id ?? id;
  const load = React.useCallback(() => {
    void refreshQueries(queryClient, { queryKey: findingKey });
    void refreshQueries(queryClient, {
      queryKey: queryKeys.findingPoCBundle(resolvedPoCId, contextTaskId || undefined),
    });
  }, [contextTaskId, findingKey, queryClient, resolvedPoCId]);

  const patchFinding = useMutation({
    mutationKey: FINDING_PATCH_KEY,
    scope: { id: "patch-finding" },
    mutationFn: ({ finding: f, patch }: { finding: Finding; patch: FindingPatch; key: typeof findingKey }) => {
      const findingId = f.finding_id as string;
      if ("severity" in patch) return api.setFindingSeverity(findingId, patch.severity);
      if ("status" in patch) return api.setFindingStatus(findingId, patch.status);
      return api.setFindingReportState(findingId, patch.report_state);
    },
    onSuccess: async (updated, { patch, key }) => {
      await writeQueryData<Finding>(queryClient, key, (current) => current && updated);
      for (const queryKey of [
        queryKeys.findingsPageAll(),
        queryKeys.findingGroupsAll(),
        queryKeys.findingAssetTreeAll(),
      ])
        queryClient.removeQueries({ queryKey, type: "inactive" });
      if ("severity" in patch)
        toast.success(t('Severity changed to "{label}"', { label: statusMeta("severity", patch.severity).label }));
      else if ("status" in patch)
        toast.success(t('Status changed to "{label}"', { label: statusMeta("finding", patch.status).label }));
      else
        toast.success(t('Report stage changed to "{label}"', { label: REPORT_STATE_META[patch.report_state].label }));
    },
    onError: (e, { key }) => {
      toast.error(t("Update failed: {error}", { error: e.message }));
      void refreshQueries(queryClient, { queryKey: key });
    },
  });
  const change = (patch: FindingPatch) => {
    if (finding && !finding.inherited)
      patchFinding.mutate({ finding: { ...finding, finding_id: finding.finding_id ?? id }, patch, key: findingKey });
  };
  const changeSeverity = (next: Severity) => next !== finding?.severity && change({ severity: next });
  const changeStatus = (next: FindingStatus) => next !== finding?.status && change({ status: next });
  const changeReportState = (next: FindingReportState) =>
    next !== (finding?.report_state ?? "none") && change({ report_state: next });

  const readError = findingQuery.isError && (
    <ReadErrorNotice error={findingQuery.error} onRetry={() => void findingQuery.refetch()} />
  );

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        {(!missing && readError) || (
          <p className="text-muted-foreground">{loaded ? t("Finding {id} not found", { id }) : t("Loading…")}</p>
        )}
        {loaded && (
          <Button asChild variant="outline">
            <Link href={backHref}>
              <ArrowLeftIcon /> {t("Back to findings")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || t("Uncategorized");
  const report = findingReportMarkdown(finding);
  // The page already displays the stale notice. Keep it in standalone clipboard copies.
  const preview = finding.report_stale ? findingReportMarkdown({ ...finding, report_stale: false }) : report;

  return (
    <Tabs value={tab} onValueChange={setTab} className="@container min-w-0 gap-4">
      <header className="wrap-anywhere flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 flex-wrap items-center gap-2 text-muted-foreground text-xs">
            <Link href={backHref} className="inline-flex items-center gap-1 hover:text-foreground">
              <ArrowLeftIcon className="size-3.5" /> {t("Back to findings")}
            </Link>
            <code className="rounded bg-muted px-1.5 py-0.5">
              <span className="sr-only">{t("Vulnerability ID")} </span>#{finding.id}
            </code>
            {finding.inherited && finding.source_task_id && (
              <Badge variant="outline" className="h-auto max-w-full whitespace-normal">
                {t("Source AutoAi run #{id} · read-only", { id: finding.source_task_id })}
              </Badge>
            )}
          </div>
          {report && <CopyButton text={report} label={t("Copy report")} successMessage={t("Detailed report copied")} />}
        </div>
        <div className="space-y-2">
          <h1 className="font-semibold @2xl:text-2xl text-xl tracking-tight">{title}</h1>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-muted-foreground text-xs">
            {finding.vulnclass && finding.vulnclass !== title && (
              <code className="rounded bg-muted px-1.5 py-0.5">
                <span className="sr-only">{t("Vulnerability type")} </span>
                {finding.vulnclass}
              </code>
            )}
            {finding.task_id ? (
              <Link
                href={`/function/tasks/detail?id=${encodeURIComponent(finding.task_id)}`}
                className="inline-flex min-w-0 @2xl:max-w-[50%] max-w-full items-center gap-1 text-primary hover:underline"
                title={finding.task_name || finding.task_description}
              >
                <span className="sr-only">{t("AutoAi run")} </span>
                <span className="truncate">
                  {finding.task_name || finding.task_description || `#${finding.task_id}`}
                </span>
                <ArrowUpRightIcon className="size-3 shrink-0" />
              </Link>
            ) : (
              <span>{t("— (AutoAi run deleted)")}</span>
            )}
            <span>
              {t("Found at")}{" "}
              <time dateTime={finding.ts} className="tabular-nums">
                {fmtTime(finding.ts)}
              </time>
            </span>
          </div>
        </div>

        <div className="overflow-hidden rounded-xl border">
          <dl className="grid @3xl:grid-cols-4 grid-cols-2 gap-px bg-border">
            <ReviewField
              label={t("Severity")}
              value={finding.severity}
              options={SEVERITIES}
              optionLabel={(value) => statusMeta("severity", value).label}
              readOnly={finding.inherited}
              onChange={changeSeverity}
            >
              <StatusBadge domain="severity" value={finding.severity} dot />
            </ReviewField>
            <ReviewField
              label={t("Triage status")}
              value={finding.status}
              options={FINDING_STATUSES}
              optionLabel={(value) => statusMeta("finding", value).label}
              readOnly={finding.inherited}
              onChange={changeStatus}
            >
              <StatusBadge domain="finding" value={finding.status} dot />
            </ReviewField>
            <ReviewField
              label={t("Report stage")}
              value={finding.report_state ?? "none"}
              options={FINDING_REPORT_STATES}
              optionLabel={(value) => (REPORT_STATE_META[value] ?? REPORT_STATE_META.none).label}
              readOnly={finding.inherited}
              onChange={changeReportState}
            >
              <ReportStateBadge state={finding.report_state} />
            </ReviewField>
            <div className="flex min-w-0 flex-col justify-between gap-1.5 bg-muted @xs:px-3 px-2 py-3">
              <dt className="text-muted-foreground text-xs">{t("Automated verification")}</dt>
              <dd className="flex items-center py-1 text-sm [&>span]:whitespace-normal">
                {finding.verification_status ? (
                  <VerificationBadge finding={finding} />
                ) : (
                  <span className="text-muted-foreground">{t("Not recorded")}</span>
                )}
              </dd>
            </div>
          </dl>
          {finding.verification_note?.trim() && (
            <div className="flex items-start gap-2 border-t bg-muted/40 px-3 py-2 text-sm">
              <InfoIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
              <p className="whitespace-pre-wrap leading-relaxed">{finding.verification_note}</p>
            </div>
          )}
        </div>
        {finding.report_stale && (
          <Alert className="border-amber-500/40 bg-amber-500/5">
            <TriangleAlertIcon className="text-amber-700 dark:text-amber-400" />
            <AlertDescription className="text-foreground">
              {t("Traffic evidence has changed; the detailed report is pending an update.")}
            </AlertDescription>
          </Alert>
        )}
        {readError}
      </header>

      <TabsList variant="line" className="w-full justify-start border-b p-0 group-data-horizontal/tabs:h-auto">
        <TabsTrigger value="overview" className="h-auto flex-none px-2 py-2 @lg:text-sm text-xs after:-bottom-px">
          {t("Overview")}
        </TabsTrigger>
        <TabsTrigger value="report" className="h-auto flex-none px-2 py-2 @lg:text-sm text-xs after:-bottom-px">
          {t("Report")}
        </TabsTrigger>
        <TabsTrigger
          value="lineage"
          className="h-auto flex-initial whitespace-normal px-2 py-2 @lg:text-sm text-xs after:-bottom-px"
        >
          {t("Exploration graph")}
        </TabsTrigger>
      </TabsList>

      <TabsContent value="overview" className="wrap-anywhere min-w-0 space-y-4">
        <FindingSummary finding={finding} />
        <FindingEvidenceView finding={finding} />
        <FindingTrafficPanel
          findingId={id}
          contextTask={contextTaskId || undefined}
          readOnly={finding.inherited}
          onChanged={load}
        />
        <FindingPoCPanel
          findingId={finding.finding_id ?? id}
          contextTaskId={contextTaskId || undefined}
          readOnly={finding.inherited}
        />
        <FindingRetestPanel findingId={id} readOnly={finding.inherited} onCompleted={load} />
      </TabsContent>
      <TabsContent value="report" className="wrap-anywhere min-w-0">
        <DetailedReport report={preview} />
      </TabsContent>
      <TabsContent value="lineage" className="min-w-0">
        <FindingLineageView findingId={finding.id} />
      </TabsContent>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailRoute />
    </React.Suspense>
  );
}
