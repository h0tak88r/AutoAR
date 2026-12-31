"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowDownIcon, ArrowUpIcon, ArrowUpRightIcon, ChevronRightIcon, InfoIcon } from "lucide-react";
import { toast } from "sonner";

import { FindingEvidenceView } from "@/components/finding-evidence-view";
import { FindingSummary } from "@/components/finding-summary";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

import { FINDING_STATUSES, VerificationBadge } from "../../../findings/_components/findings-table";

type FindingSortField = "time";

const FINDING_SORT_FIELDS: readonly FindingSortField[] = ["time"];
const FINDING_SORT_PREFERENCE_KEY = "artex_task_findings_sort";

function findingLabel(finding: Finding): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return t("Uncategorized");
}

function Row({
  f,
  contextTaskId,
  onStatus,
}: {
  f: Finding;
  contextTaskId: string;
  onStatus: (f: Finding, next: FindingStatus) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const panelId = React.useId();
  const poeLevel = f.poe_level ?? 0;
  const hasVerification = Boolean(f.verification_status) || poeLevel > 0 || Boolean(f.verification_note?.trim());
  const detailsLink = f.finding_id && (
    <Link
      href={
        f.inherited
          ? `/function/findings/detail?id=${f.finding_id}&context_task=${contextTaskId}&from_task=${contextTaskId}`
          : `/function/findings/detail?id=${f.finding_id}&from_task=${contextTaskId}`
      }
      className="inline-flex items-center gap-1 font-medium text-primary text-xs hover:underline"
      title={t("View vulnerability details")}
    >
      {t("Details")}
      <ArrowUpRightIcon className="size-3.5" />
    </Link>
  );

  return (
    <div className="border-b last:border-b-0">
      <div className="flex @4xl:grid @4xl:grid-cols-[minmax(0,1fr)_10rem_10rem_11rem] flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 text-sm hover:bg-accent/40">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={open ? panelId : undefined}
          onClick={() => setOpen((o) => !o)}
          className="flex w-full min-w-0 items-start gap-2 rounded text-start focus-visible:ring-2 focus-visible:ring-ring"
        >
          <ChevronRightIcon
            className={cn("mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <span className="grid min-w-0 flex-1 @2xl:grid-cols-[6rem_minmax(0,1fr)] grid-cols-1 items-start gap-x-2 gap-y-1">
            <StatusBadge domain="severity" value={f.severity} dot className="w-fit max-w-full whitespace-normal" />
            <span className="flex min-w-0 flex-col items-start gap-1">
              <span className={cn("max-w-full font-medium", open ? "wrap-anywhere" : "truncate")}>
                {findingLabel(f)}
              </span>
              {f.inherited && f.source_task_id && (
                <Badge variant="outline" className="wrap-anywhere h-auto max-w-full whitespace-normal">
                  {t("Source #{id} · read-only", { id: f.source_task_id })}
                </Badge>
              )}
              {!open && f.summary && (
                <span className="max-w-full truncate text-muted-foreground text-xs">{f.summary}</span>
              )}
            </span>
          </span>
        </button>
        <div className="flex min-w-0 max-w-full @4xl:flex-col flex-wrap @4xl:items-start items-center gap-1">
          <Badge variant="outline" className="h-auto max-w-full whitespace-normal">
            {t("Traffic evidence {count}", { count: f.traffic_count ?? 0 })}
          </Badge>
          {!open && f.assets && f.assets.length > 0 && (
            <span className="@lg:flex hidden max-w-full items-center gap-1">
              {f.assets.slice(0, 2).map((a) => (
                <code
                  key={a.id}
                  className="max-w-[10rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                  title={`${a.type} · ${a.label}`}
                >
                  {a.label}
                </code>
              ))}
              {f.assets.length > 2 && (
                <span className="shrink-0 text-muted-foreground text-xs">+{f.assets.length - 2}</span>
              )}
            </span>
          )}
        </div>
        {f.finding_id && !f.inherited ? (
          <Select value={f.status} onValueChange={(v) => onStatus(f, v as FindingStatus)}>
            <SelectTrigger
              size="sm"
              aria-label={`${t("Triage status")} · ${statusMeta("finding", f.status).label}`}
              className="max-w-full border-transparent px-1 hover:border-border hover:bg-muted data-[size=sm]:h-auto"
            >
              <StatusBadge domain="finding" value={f.status} dot className="whitespace-normal" />
            </SelectTrigger>
            <SelectContent position="popper" align="end">
              <SelectGroup>
                {FINDING_STATUSES.map((st) => (
                  <SelectItem key={st} value={st}>
                    {statusMeta("finding", st).label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        ) : (
          <StatusBadge domain="finding" value={f.status} dot className="@4xl:ms-1 w-fit whitespace-normal" />
        )}
        <div className="ms-auto flex @4xl:flex-col flex-wrap @4xl:items-end items-center justify-end gap-x-3 gap-y-1">
          <time dateTime={f.ts} className="text-muted-foreground text-xs tabular-nums">
            {new Date(f.ts).toLocaleString(intlLocale)}
          </time>
          {!open && detailsLink}
        </div>
      </div>
      {open && (
        <div id={panelId} className="wrap-anywhere min-w-0 space-y-3 border-t bg-muted/30 @lg:p-4 p-2">
          {(hasVerification || detailsLink) && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-1 text-xs">
              {hasVerification && (
                <>
                  <span className="text-muted-foreground">{t("Automated verification")}</span>
                  {f.verification_status ? <VerificationBadge finding={f} /> : <span>{t("Not recorded")}</span>}
                  {poeLevel > 0 && f.verification_status !== "verified" && (
                    <Badge variant="outline">{t("PoE L{level}", { level: poeLevel })}</Badge>
                  )}
                </>
              )}
              {detailsLink && <span className="ms-auto">{detailsLink}</span>}
              {f.verification_note?.trim() && (
                <p className="flex w-full items-start gap-2 whitespace-pre-wrap text-sm leading-relaxed">
                  <InfoIcon className="mt-1 size-4 shrink-0 text-muted-foreground" />
                  {f.verification_note}
                </p>
              )}
            </div>
          )}
          <FindingSummary finding={f} />
          <FindingEvidenceView finding={f} />
        </div>
      )}
    </div>
  );
}

export function FindingsTab({ taskId }: { taskId: string }) {
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    FINDING_SORT_PREFERENCE_KEY,
    FINDING_SORT_FIELDS,
    "time",
    "desc",
  );

  React.useEffect(() => {
    let active = true;
    const load = () => {
      api
        .findings(taskId)
        .then((fs) => {
          if (active) setFindings(fs);
        })
        .catch(() => {
          // Keep the last successful snapshot during transient refresh failures.
        });
    };
    load();
    const stopPolling = setVisibleInterval(load, 3000);
    return () => {
      active = false;
      stopPolling();
    };
  }, [taskId]);

  const onStatus = React.useCallback(async (f: Finding, next: FindingStatus) => {
    if (f.inherited || !f.finding_id || next === f.status) return;
    const prev = f.status;
    setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: next } : x)));
    try {
      await api.setFindingStatus(f.finding_id, next);
      toast.success(t('Marked as "{status}"', { status: statusMeta("finding", next).label }));
    } catch (e) {
      setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: prev } : x)));
      toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    }
  }, []);

  const items = findings
    .filter((f) => f.task_id === taskId || f.inherited)
    .sort((a, b) => {
      const compared = Date.parse(a.ts) - Date.parse(b.ts);
      if (compared !== 0) return sortPreference.direction === "asc" ? compared : -compared;
      return b.id.localeCompare(a.id, undefined, { numeric: true });
    });

  return (
    <Card className="@container overflow-hidden py-0">
      <CardContent className="px-0">
        <div className="flex items-center border-b px-4 py-2 text-muted-foreground text-xs">
          <span className="min-w-0 flex-1">{t("Vulnerabilities")}</span>
          <button
            type="button"
            className="inline-flex items-center gap-1 outline-none focus-visible:underline"
            aria-label={
              sortPreference.direction === "asc"
                ? t("Discovery time currently ascending, click to toggle sort direction")
                : t("Discovery time currently descending, click to toggle sort direction")
            }
            onClick={() =>
              setSortPreference((current) => ({
                field: "time",
                direction: current.direction === "asc" ? "desc" : "asc",
              }))
            }
          >
            <span>{t("Discovery time")}</span>
            {sortPreference.direction === "asc" ? (
              <ArrowUpIcon className="size-3.5" />
            ) : (
              <ArrowDownIcon className="size-3.5" />
            )}
          </button>
        </div>
        {items.map((f) => (
          <Row key={f.id} f={f} contextTaskId={taskId} onStatus={onStatus} />
        ))}
        {items.length === 0 && (
          <p className="px-4 py-8 text-center text-muted-foreground text-sm">
            {t("No confirmed findings yet for this AutoAi run or its directly linked runs.")}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
