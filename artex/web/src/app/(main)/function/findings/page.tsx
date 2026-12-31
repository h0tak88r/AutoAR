"use client";

import * as React from "react";

import Link from "next/link";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowUpRightIcon,
  BugIcon,
  ChevronRightIcon,
  CircleCheckIcon,
  ClockIcon,
  DownloadIcon,
  FileUpIcon,
  InfoIcon,
  SearchIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { FindingRetestDialog } from "@/components/finding-retest-dialog";
import { ReadErrorNotice } from "@/components/read-error-notice";
import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { updateQuery } from "@/lib/navigation";
import { OPENED_RECORD, POLL, refreshQueries, writeQueriesData, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import { useLastData } from "@/lib/query/use-last-data";
import { statusMeta } from "@/lib/status";
import type {
  ActiveFindingRetest,
  Finding,
  FindingGroup,
  FindingQuery,
  FindingReportState,
  FindingStatus,
  FindingsPage as FindingsPageData,
  Severity,
  VerificationStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { useActiveCompany } from "@/stores/company/company-store";

import { AssetTree, assetPathOf } from "./_components/asset-tree";
import {
  FINDING_PATCH_KEY,
  FINDING_REPORT_STATES,
  FINDING_STATUSES,
  type FindingEdit,
  type FindingPatch,
  type FindingReport,
  FindingsTable,
  findingRowKey,
  isSameFinding,
  REPORT_STATE_META,
  SEVERITIES,
  UNASSIGNED_TASK,
  VERIFICATION_META,
  VERIFICATION_STATUSES,
} from "./_components/findings-table";
import {
  createInitialFindingsPageState,
  DEFAULT_GROUP_PAGE,
  EMPTY_STATS,
  type ExportFormat,
  type ExportScope,
  FINDING_VIEWS,
  type FindingEditUpdate,
  type FindingListPreferences,
  type FindingView,
  findingsPageReducer,
  type GroupPage,
} from "./_state/findings-page.reducer";

const FINDING_LIST_PREFERENCE_KEY = "artex_finding_list_preferences";

function findingGroupKey(group: FindingGroup) {
  return group.task_id === null ? UNASSIGNED_TASK : String(group.task_id);
}

const RESULT_SET_KEYS = [
  "severity",
  "status",
  "reportState",
  "verificationStatus",
  "vulnclass",
  "task",
  "query",
  "sort",
  "company",
  "assetScope",
] as const;

function sameResultSet(a: Partial<FindingQuery>, b: Partial<FindingQuery>) {
  return RESULT_SET_KEYS.every((key) => JSON.stringify(a[key]) === JSON.stringify(b[key]));
}

function filteredOut(filters: Partial<FindingQuery>, confirmed: Partial<FindingQuery>) {
  return (Object.keys(confirmed) as (keyof FindingQuery)[]).some(
    (key) => filters[key] && filters[key] !== "all" && filters[key] !== confirmed[key],
  );
}

const NO_ACTIVE_RETESTS: Record<string, ActiveFindingRetest> = {};

function activeRetestsByFinding(rows: ActiveFindingRetest[]): Record<string, ActiveFindingRetest> {
  return Object.fromEntries(rows.map((item) => [item.finding_id, item]));
}

type FindingRowProps = Omit<React.ComponentProps<typeof FindingsTable>, "items" | "selectAllLabel">;

function FindingGroupFindings({
  groupKey,
  groupPage,
  filterQuery,
  onPageChange,
  rowProps,
}: {
  groupKey: string;
  groupPage: GroupPage;
  filterQuery: Omit<FindingQuery, "page" | "pageSize">;
  onPageChange: (next: GroupPage) => void;
  rowProps: FindingRowProps;
}) {
  const params = { ...groupPage, ...filterQuery, task: groupKey };
  const groupQuery = useQuery({
    queryKey: queryKeys.findingsPage(params),
    queryFn: () => api.findingsPage(params),
    placeholderData: keepPreviousData,
    refetchInterval: 5000,
    ...POLL,
  });
  const data = groupQuery.data;
  const fetching = groupQuery.isFetching;

  React.useEffect(() => {
    if (!data || fetching) return;
    const lastPage = Math.max(1, Math.ceil(data.total / groupPage.pageSize));
    if (groupPage.page > lastPage) onPageChange({ page: lastPage, pageSize: groupPage.pageSize });
  }, [data, fetching, groupPage, onPageChange]);

  return (
    <CardContent className="@container px-0">
      {groupQuery.isError && (
        <div className="p-6">
          <ReadErrorNotice error={groupQuery.error} onRetry={() => void groupQuery.refetch()} />
        </div>
      )}
      {fetching && !data && (
        <div className="flex min-h-36 items-center justify-center">
          <Spinner />
        </div>
      )}
      {data && (!groupQuery.isError || data.items.length > 0) && (
        <>
          <FindingsTable items={data.items} selectAllLabel={t("Select all on this page in this group")} {...rowProps} />
          <TablePagination
            page={groupPage.page}
            pageSize={groupPage.pageSize}
            total={data.total}
            onPageChange={(nextPage) => onPageChange({ page: nextPage, pageSize: groupPage.pageSize })}
            onPageSizeChange={(nextSize) => onPageChange({ page: 1, pageSize: nextSize })}
          />
        </>
      )}
    </CardContent>
  );
}

export default function FindingsPage() {
  // The sidebar's company switcher narrows everything below on the server: the
  // flat and grouped lists, the asset tree and the stat cards all send `company`.
  // Undefined means all companies.
  const company = useActiveCompany();
  const [urlView, setUrlView] = useQueryState("view", "flat", FINDING_VIEWS);
  const [state, dispatch] = React.useReducer(findingsPageReducer, urlView as FindingView, (initialView) => ({
    ...createInitialFindingsPageState(),
    view: initialView,
    company,
  }));
  if (state.company !== company) dispatch({ type: "companyChanged", company });
  React.useEffect(() => {
    dispatch({ type: "viewChanged", view: urlView as FindingView });
  }, [urlView]);
  const view = urlView as FindingView;
  const { filters, asset, grouped, exportDialog, deepen, retest, expandedRow } = state;
  const { severity, status, reportState, verificationStatus, vulnclass, task, sort, search, query } = filters;
  const { page: flatPage, size: flatPageSize } = state.pagination;
  const { scope: assetScope } = asset;
  const { expanded: expandedGroups, pages: groupPages } = grouped;
  const { page, size: pageSize } = state.groupPagination;
  const { preferencesHydrated } = state;
  const selectedIds = state.selection;
  const { key: expanded, edit } = expandedRow;
  const deepenFinding = deepen.finding;
  const retestFinding = retest.finding;

  const queryClient = useQueryClient();
  const filterQuery = { severity, status, reportState, verificationStatus, vulnclass, query, sort, company, task };

  // The asset view's right-hand list = the flat list + a filter for the selected subtree, so both views share one list state.
  const activeAssetScope = view === "asset" ? assetScope : null;

  // The flat view's current page; the task filter goes to the backend, sharing the same filter set as the grouped view.
  const flatParams = {
    page: flatPage,
    pageSize: flatPageSize,
    ...filterQuery,
    assetScope: activeAssetScope ?? undefined,
  };
  const flatKey = queryKeys.findingsPage(flatParams);
  const flatQuery = useQuery({
    queryKey: flatKey,
    queryFn: () => api.findingsPage(flatParams),
    enabled: preferencesHydrated && view !== "grouped",
    placeholderData: (previous, previousQuery) =>
      previousQuery && sameResultSet(previousQuery.queryKey[1], flatParams) ? previous : undefined,
    ...(view === "flat" ? { refetchInterval: 5000, ...POLL } : {}),
  });
  const flatItems = flatQuery.data?.items ?? [];
  const flatTotal = flatQuery.data?.total ?? 0;

  // The whole asset tree. The tree doesn't change with the selected node (otherwise picking one would collapse it
  // into a single chain), so no picked node here. Queried on view entry / filter change (plus actively re-pulled
  // after this page mutates a finding); no polling.
  const assetTreeQuery = useQuery({
    queryKey: queryKeys.findingAssetTree(filterQuery),
    queryFn: () => api.findingAssetTree(filterQuery),
    enabled: preferencesHydrated && view === "asset",
  });
  const assetTree = assetTreeQuery.data;

  const groupsParams = { page, pageSize, ...filterQuery };
  const groupsQuery = useQuery({
    queryKey: queryKeys.findingGroups(groupsParams),
    queryFn: () => api.findingGroups(groupsParams),
    enabled: preferencesHydrated && view === "grouped",
    placeholderData: (previous, previousQuery) =>
      previousQuery && sameResultSet(previousQuery.queryKey[1], groupsParams) ? previous : undefined,
    refetchInterval: 5000,
    ...POLL,
  });
  const groups = groupsQuery.data?.items ?? [];
  const groupTotal = useLastData(groupsQuery.data?.total, JSON.stringify(filterQuery)) ?? 0;
  const groupsSettled = groupsQuery.isSuccess && !groupsQuery.isPlaceholderData && !groupsQuery.isFetching;

  // Whole-table aggregates (stat cards + vuln-class options) — independent of the
  // current page, so they stay exact.
  const statsQuery = useQuery({
    queryKey: queryKeys.findingStats(company),
    queryFn: () => api.findingStats(company),
    refetchInterval: 5000,
    ...POLL,
  });
  const stats = statsQuery.data ?? EMPTY_STATS;
  const statsLoaded = statsQuery.data !== undefined;
  const statsFresh = useReadState(queryKeys.findingStats(company)).fresh;
  const refreshStats = () => void refreshQueries(queryClient, { queryKey: queryKeys.findingStats(company) });

  // One lightweight request covers all rows/views, avoiding per-row fetches of full retest history.
  const activeRetestsQuery = useQuery({
    queryKey: queryKeys.activeFindingRetests(),
    queryFn: api.activeFindingRetests,
    select: activeRetestsByFinding,
    refetchInterval: 3000,
    ...POLL,
  });
  const activeRetests = activeRetestsQuery.data ?? NO_ACTIVE_RETESTS;
  const retestsFailed = React.useRef(false);
  React.useEffect(() => {
    if (activeRetestsQuery.dataUpdatedAt) retestsFailed.current = false;
  }, [activeRetestsQuery.dataUpdatedAt]);
  React.useEffect(() => {
    if (!activeRetestsQuery.error || !activeRetestsQuery.errorUpdatedAt || retestsFailed.current) return;
    retestsFailed.current = true;
    toast.error(t("Failed to load retest status: {error}", { error: activeRetestsQuery.error.message }));
  }, [activeRetestsQuery.error, activeRetestsQuery.errorUpdatedAt]);
  const activeRetestFingerprint = Object.values(activeRetests)
    .map((item) => item.id)
    .join(",");

  // The inline expanded detailed report: long-form Markdown the list query doesn't include, so it is fetched once by
  // finding_id on expand; done with empty text = no report yet.
  const reportFindingId = expanded ? expandedRow.findingId : null;
  const reportQuery = useQuery({
    queryKey: queryKeys.getFinding(reportFindingId ?? ""),
    queryFn: () => api.getFinding(reportFindingId as string),
    enabled: !!reportFindingId,
    select: ({ report, traffic_count, report_stale }) => ({ report, traffic_count, report_stale }),
    ...OPENED_RECORD,
  });
  const reports: Record<string, FindingReport> = {};
  if (expanded && reportFindingId) {
    if (reportQuery.isError) reports[expanded] = { status: "error" };
    else if (reportQuery.data === undefined) reports[expanded] = { status: "loading" };
    else reports[expanded] = { status: "done", ...reportQuery.data };
  }

  React.useEffect(() => {
    const raw = getLocalStorageValue(FINDING_LIST_PREFERENCE_KEY);
    let restoredView: FindingView | undefined;
    const restored: Partial<FindingListPreferences> = {};
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as {
          view?: unknown;
          severity?: unknown;
          status?: unknown;
          reportState?: unknown;
          verificationStatus?: unknown;
          vulnclass?: unknown;
          task?: unknown;
          sort?: unknown;
        };
        if (FINDING_VIEWS.includes(parsed.view as FindingView)) restoredView = parsed.view as FindingView;
        if (parsed.severity === "all" || SEVERITIES.includes(parsed.severity as Severity)) {
          restored.severity = parsed.severity as "all" | Severity;
        }
        if (parsed.status === "all" || FINDING_STATUSES.includes(parsed.status as FindingStatus)) {
          restored.status = parsed.status as "all" | FindingStatus;
        }
        if (parsed.reportState === "all" || FINDING_REPORT_STATES.includes(parsed.reportState as FindingReportState)) {
          restored.reportState = parsed.reportState as "all" | FindingReportState;
        }
        if (
          parsed.verificationStatus === "all" ||
          VERIFICATION_STATUSES.includes(parsed.verificationStatus as VerificationStatus)
        ) {
          restored.verificationStatus = parsed.verificationStatus as "all" | VerificationStatus;
        }
        if (typeof parsed.vulnclass === "string" && parsed.vulnclass) restored.vulnclass = parsed.vulnclass;
        if (typeof parsed.task === "string" && parsed.task) restored.task = parsed.task;
        if (parsed.sort === "severity" || parsed.sort === "time") restored.sort = parsed.sort;
      } catch {
        // Ignore malformed or legacy preferences and retain the defaults.
      }
    }
    const hasExplicitView = new URLSearchParams(window.location.search).has("view");
    if (!hasExplicitView) {
      const nextView: FindingView = restoredView ?? "flat";
      updateQuery({ view: nextView }, "replace");
      dispatch({ type: "preferencesRestored", view: nextView, filters: restored });
    } else {
      dispatch({ type: "preferencesRestored", filters: restored });
    }
  }, []);

  React.useEffect(() => {
    if (!preferencesHydrated) return;
    setLocalStorageValue(
      FINDING_LIST_PREFERENCE_KEY,
      JSON.stringify({ view, severity, status, reportState, verificationStatus, vulnclass, task, sort }),
    );
  }, [preferencesHydrated, reportState, severity, sort, status, task, verificationStatus, view, vulnclass]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: the reducer reads the latest search; re-arm on every keystroke.
  React.useEffect(() => {
    const timer = window.setTimeout(() => dispatch({ type: "searchDebounced" }), 300);
    return () => window.clearTimeout(timer);
  }, [search]);

  // setFindings rewrites the same finding in every cached page of both views at once, so switching views never shows stale state.
  const setFindings = (finding: Finding, update: (current: Finding[]) => Finding[]) => {
    return writeQueriesData<FindingsPageData>(
      queryClient,
      {
        queryKey: queryKeys.findingsPageAll(),
        predicate: (query) =>
          !!(query.state.data as FindingsPageData | undefined)?.items.some((x) => isSameFinding(x, finding)),
      },
      (current) => (current ? { ...current, items: update(current.items) } : current),
      { restart: false },
    );
  };

  const removeFinding = (finding: Finding, confirmed?: Partial<FindingQuery>) =>
    writeQueriesData<FindingsPageData>(
      queryClient,
      {
        queryKey: queryKeys.findingsPageAll(),
        predicate: (query) => !confirmed || filteredOut(query.queryKey[1] as Partial<FindingQuery>, confirmed),
      },
      (current) =>
        current?.items.some((x) => isSameFinding(x, finding))
          ? {
              ...current,
              items: current.items.filter((x) => !isSameFinding(x, finding)),
              total: Math.max(0, current.total - 1),
            }
          : current,
      { restart: false },
    );

  const toggleSelected = React.useCallback((id: string, checked: boolean) => {
    dispatch({ type: "selectionToggled", ids: [id], checked });
  }, []);

  const toggleSelectedPage = React.useCallback((ids: string[], checked: boolean) => {
    dispatch({ type: "selectionToggled", ids, checked });
  }, []);

  const exportFindings = useMutation({
    mutationFn: () =>
      api.exportFindings({
        format: exportDialog.format,
        scope: exportDialog.scope,
        filters: { ...filterQuery, assetScope: activeAssetScope ?? undefined },
        ids: [...selectedIds],
      }),
    onSuccess: () => {
      dispatch({ type: "exportDialogChanged", patch: { open: false } });
      toast.success(t("Export download started"));
    },
    onError: (e) => toast.error(t("Export failed: {error}", { error: e.message })),
  });
  const exporting = exportFindings.isPending;

  const refreshFindings = () => {
    void refreshQueries(queryClient, { queryKey: queryKeys.findingsPageAll() });
    void refreshQueries(queryClient, { queryKey: queryKeys.findingGroupsAll() });
    void refreshQueries(queryClient, { queryKey: queryKeys.findingAssetTreeAll() });
  };

  // A started or finished retest may change triage status (and asset counts under the status filter): refresh the current view.
  const lastRetestFingerprint = React.useRef(activeRetestFingerprint);
  React.useEffect(() => {
    if (lastRetestFingerprint.current === activeRetestFingerprint) return;
    lastRetestFingerprint.current = activeRetestFingerprint;
    refreshFindings();
  });

  React.useEffect(() => {
    if (!groupsSettled) return;
    const lastPage = Math.max(1, Math.ceil(groupTotal / pageSize));
    if (page > lastPage)
      dispatch({ type: "groupPagination", action: { type: "pagination/pageChanged", page: lastPage } });
  }, [groupTotal, groupsSettled, page, pageSize]);

  const flatSettled = flatQuery.isSuccess && !flatQuery.isPlaceholderData && !flatQuery.isFetching;
  React.useEffect(() => {
    if (!flatSettled) return;
    const lastPage = Math.max(1, Math.ceil(flatTotal / flatPageSize));
    if (flatPage > lastPage) dispatch({ type: "pagination/pageChanged", page: lastPage });
  }, [flatSettled, flatTotal, flatPage, flatPageSize]);

  React.useEffect(() => {
    if (!statsFresh) return;
    if (vulnclass !== "all" && !stats.vulnclasses.includes(vulnclass)) {
      dispatch({ type: "filterChanged", patch: { vulnclass: "all" } });
    }
    if (
      task !== "all" &&
      task !== UNASSIGNED_TASK &&
      !(stats.tasks ?? []).some((option) => String(option.id) === task)
    ) {
      dispatch({ type: "filterChanged", patch: { task: "all" } });
    }
  }, [stats, statsFresh, task, vulnclass]);

  const patchFinding = useMutation({
    mutationKey: FINDING_PATCH_KEY,
    scope: { id: "patch-finding" },
    mutationFn: async ({ finding, patch }: { finding: Finding; patch: FindingPatch }) => {
      const id = finding.finding_id as string;
      if ("status" in patch) await api.setFindingStatus(id, patch.status);
      else if ("report_state" in patch) await api.setFindingReportState(id, patch.report_state);
    },
    onSuccess: async (_, { finding, patch }) => {
      await setFindings(finding, (cur) => cur.map((x) => (isSameFinding(x, finding) ? { ...x, ...patch } : x)));
      refreshStats();
      if ("status" in patch) {
        toast.success(t('Marked as "{label}"', { label: statusMeta("finding", patch.status).label }));
        // drop the row if it no longer matches the status filter
        await removeFinding(finding, { status: patch.status });
      } else if ("report_state" in patch) {
        toast.success(t('Report stage set to "{label}"', { label: REPORT_STATE_META[patch.report_state].label }));
        await removeFinding(finding, { reportState: patch.report_state });
      }
    },
    onError: (e) => toast.error(t("Update failed: {error}", { error: e.message })),
    onSettled: refreshFindings,
  });

  const updateStatus = (f: Finding, next: FindingStatus) => {
    if (f.finding_id && next !== f.status) patchFinding.mutate({ finding: f, patch: { status: next } });
  };

  const updateReportState = (f: Finding, next: FindingReportState) => {
    if (f.finding_id && next !== (f.report_state ?? "none"))
      patchFinding.mutate({ finding: f, patch: { report_state: next } });
  };

  // bulkUpdate sets the same triage status or report stage on every selected finding, then
  // reloads the current view so rows hidden by the filter disappear.
  const bulkUpdate = useMutation({
    mutationFn: async (change: { status: FindingStatus } | { reportState: FindingReportState }) => {
      const ids = [...selectedIds];
      if ("status" in change) {
        const r = await api.bulkSetFindingStatus(ids, change.status);
        const label = statusMeta("finding", change.status).label;
        return t('Marked {count} findings as "{label}"', { count: r.updated, label });
      }
      const r = await api.bulkSetFindingReportState(ids, change.reportState);
      const label = REPORT_STATE_META[change.reportState].label;
      return t('Set report stage of {count} findings to "{label}"', { count: r.updated, label });
    },
    onSuccess: (message) => {
      dispatch({ type: "selection/cleared" });
      toast.success(message);
      refreshFindings();
      refreshStats();
    },
    onError: (e) => toast.error(t("Bulk update failed: {error}", { error: e.message })),
  });
  const bulkBusy = bulkUpdate.isPending;
  const applyBulkStatus = (next: FindingStatus) => {
    if (selectedIds.size === 0 || bulkBusy) return;
    bulkUpdate.mutate({ status: next });
  };
  const applyBulkReportState = (next: FindingReportState) => {
    if (selectedIds.size === 0 || bulkBusy) return;
    bulkUpdate.mutate({ reportState: next });
  };

  // Inline editable buffer: the expanded row's name/category/severity, initialized from the row on expand and cleared on collapse.
  // Only one row expands at a time, so one buffer suffices.
  // FindingsTable's onEditChange takes a SetStateAction (it uses functional updates); the reducer applies it to the current buffer.
  const setEdit = React.useCallback((next: FindingEditUpdate) => dispatch({ type: "editChanged", edit: next }), []);

  // toggle expands/collapses a row; a fresh expand initializes the edit buffer and shows that finding's report.
  const toggleRow = (f: Finding) => {
    const key = findingRowKey(f);
    if (expanded === key) {
      dispatch({ type: "rowCollapsed" });
      return;
    }
    const edit = { name: f.name ?? "", vulnclass: f.vulnclass, severity: f.severity };
    editBase.current = edit;
    dispatch({ type: "rowExpanded", key, findingId: f.finding_id ?? null, edit });
  };

  // saveEdit saves the expanded row's name/category/severity, writes back to the local list and refreshes stats (the category dropdown / severity counts may change).
  const editBase = React.useRef<FindingEdit | null>(null);
  const save = useMutation({
    mutationFn: ({ finding, fields }: { finding: Finding; fields: Partial<FindingEdit> }) =>
      api.updateFinding(finding.finding_id as string, fields),
    onSuccess: async (updated, { finding: f }) => {
      await setFindings(f, (cur) =>
        cur.map((x) =>
          isSameFinding(x, f)
            ? { ...x, name: updated.name, vulnclass: updated.vulnclass, severity: updated.severity }
            : x,
        ),
      );
      await removeFinding(f, { severity: updated.severity, vulnclass: updated.vulnclass });
      toast.success(t("Saved"));
      refreshStats();
      refreshFindings();
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });
  const saving = save.isPending;
  const saveEdit = (f: Finding) => {
    const base = editBase.current;
    if (!f.finding_id || !edit || !base) return;
    const fields: Partial<FindingEdit> = {};
    if (edit.name.trim() !== base.name) fields.name = edit.name.trim();
    if (edit.vulnclass.trim() !== base.vulnclass) fields.vulnclass = edit.vulnclass.trim();
    if (edit.severity !== base.severity) fields.severity = edit.severity;
    if (Object.keys(fields).length === 0) return;
    save.mutate(
      { finding: f, fields },
      {
        onSuccess: () => {
          if (editBase.current !== base) return;
          editBase.current = { ...base, ...fields };
        },
      },
    );
  };

  // deleteFinding deletes one vulnerability (with confirmation): on success it removes it from the list, collapses the row, and refreshes stats.
  const deleteFinding = async (f: Finding) => {
    if (!f.finding_id) return;
    try {
      await api.deleteFinding(f.finding_id);
      queryClient.removeQueries({ queryKey: queryKeys.getFindingAll(f.finding_id) });
      await removeFinding(f);
      const rowKey = findingRowKey(f);
      dispatch({ type: "findingDeleted", findingId: f.finding_id as string, rowKey });
      toast.success(t("Vulnerability deleted"));
      refreshStats();
      refreshFindings();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  };

  const openDeepen = React.useCallback((f: Finding) => {
    dispatch({ type: "deepenOpened", finding: f });
  }, []);

  const setRetestFinding = React.useCallback((finding: Finding | null) => {
    dispatch({ type: "retestTargetChanged", finding });
  }, []);

  const setAssetScope = React.useCallback((scope: string | null) => {
    dispatch({ type: "assetScopeSelected", scope });
  }, []);

  const deepenRequest = useMutation({
    mutationFn: ({ finding, description }: { finding: Finding; description: string }) =>
      api.deepenFinding(finding.finding_id as string, description),
    onSuccess: (result) => {
      toast.success(
        result.queued
          ? t("Deepen intent #{id} has entered the AutoAi run queue", { id: result.intent_id })
          : t("Created high-priority worker intent #{id}", { id: result.intent_id }),
      );
      refreshFindings();
      dispatch({ type: "deepenClosed" });
    },
    onError: (error) => toast.error(t("Submit failed: {error}", { error: error.message })),
  });
  const deepening = deepenRequest.isPending;
  const submitDeepen = () => {
    if (!deepenFinding?.finding_id || !deepen.description.trim() || deepening) return;
    deepenRequest.mutate({ finding: deepenFinding, description: deepen.description.trim() });
  };

  const markRetestStarted = async (retest: ActiveFindingRetest) => {
    await queryClient.cancelQueries({ queryKey: queryKeys.activeFindingRetests() });
    void writeQueryData<ActiveFindingRetest[]>(queryClient, queryKeys.activeFindingRetests(), (rows = []) => [
      ...rows.filter((item) => item.finding_id !== retest.finding_id),
      retest,
    ]);
  };

  const statCards = [
    { label: t("Total findings"), value: stats.total, icon: BugIcon },
    { label: t("Pending"), value: stats.pending, tone: "text-amber-500", icon: ClockIcon },
    { label: t("Submitted"), value: stats.submitted, tone: "text-amber-500", icon: FileUpIcon },
    { label: t("Accepted"), value: stats.accepted, tone: "text-emerald-500", icon: CircleCheckIcon },
    { label: t("Critical"), value: stats.critical, tone: "text-rose-600", icon: ShieldAlertIcon },
    { label: t("High"), value: stats.high, tone: "text-red-500", icon: TriangleAlertIcon },
    { label: t("Medium"), value: stats.medium, tone: "text-amber-500", icon: TriangleAlertIcon },
    { label: t("Low"), value: stats.low, tone: "text-slate-500", icon: InfoIcon },
  ];

  // The "current filter" count in the export dialog: both views share the same filters, only the counting source differs.
  // The flat and asset views share the flat list state; the grouped view's figure comes from the group API's finding_total.
  const filteredTotal = view === "grouped" ? (groupsQuery.data?.finding_total ?? 0) : flatTotal;
  const assetPath = React.useMemo(
    () => (view === "asset" ? assetPathOf(assetTree?.nodes ?? [], assetScope) : []),
    [assetScope, assetTree?.nodes, view],
  );

  const rowProps = {
    selectedIds,
    onToggleSelected: toggleSelected,
    onToggleSelectedPage: toggleSelectedPage,
    expandedKey: expanded,
    onToggleRow: toggleRow,
    reports,
    onRetryReport: () => void reportQuery.refetch(),
    edit,
    onEditChange: setEdit,
    saving,
    onSave: saveEdit,
    onStatusChange: updateStatus,
    onReportStateChange: updateReportState,
    onRetest: setRetestFinding,
    activeRetests,
    onDeepen: openDeepen,
    onDelete: deleteFinding,
  };

  // The flat view and the asset view's right side are the same table + pagination, differing only in filter conditions.
  const flatFailed = flatQuery.isError && flatItems.length === 0;
  const flatListCard = (
    <Card className="gap-0 py-0">
      <CardContent className="@container px-0">
        {flatQuery.isError && (
          <div className="p-6">
            <ReadErrorNotice error={flatQuery.error} onRetry={() => void flatQuery.refetch()} />
          </div>
        )}
        {!flatFailed &&
          (flatQuery.isPending ? (
            <div className="flex min-h-36 items-center justify-center">
              <Spinner />
            </div>
          ) : (
            <>
              <FindingsTable items={flatItems} selectAllLabel={t("Select all on this page")} {...rowProps} />
              <TablePagination
                page={flatPage}
                pageSize={flatPageSize}
                total={flatTotal}
                onPageChange={(nextPage) => dispatch({ type: "pagination/pageChanged", page: nextPage })}
                onPageSizeChange={(nextSize) => {
                  dispatch({ type: "pagination/sizeChanged", size: nextSize });
                }}
                pageSizeOptions={[10, 20, 50, 100]}
              />
            </>
          ))}
      </CardContent>
    </Card>
  );

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("Findings")}</h1>
          <p className="text-muted-foreground text-sm">{t("Vulnerabilities of all AutoAi runs")}</p>
        </div>
        <Tabs
          value={view}
          onValueChange={(v) => {
            const next = v as FindingView;
            setUrlView(next);
            dispatch({ type: "viewChanged", view: next });
          }}
        >
          <TabsList>
            <TabsTrigger value="flat">{t("All findings")}</TabsTrigger>
            <TabsTrigger value="grouped">{t("By AutoAi run")}</TabsTrigger>
            <TabsTrigger value="asset">{t("By asset")}</TabsTrigger>
          </TabsList>
        </Tabs>
      </div>
      <div className="flex flex-1 flex-col gap-4 md:gap-6">
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 lg:grid-cols-8">
          {statCards.map((stat) => {
            const StatIcon = stat.icon;
            return (
              <Card key={stat.label} className="gap-1 py-4">
                <CardHeader className="px-4">
                  <CardDescription>{stat.label}</CardDescription>
                  <CardTitle className={cn("flex items-center gap-2 text-2xl tabular-nums", stat.tone)}>
                    <StatIcon className="size-5" aria-hidden="true" />
                    {statsLoaded ? stat.value : "—"}
                  </CardTitle>
                </CardHeader>
              </Card>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <InputGroup className="w-full sm:w-72">
            <InputGroupInput
              type="search"
              value={search}
              onChange={(event) => dispatch({ type: "filterChanged", patch: { search: event.target.value } })}
              placeholder={t("Search findings")}
              aria-label={t("Search findings")}
            />
            <InputGroupAddon>
              <SearchIcon aria-hidden="true" />
            </InputGroupAddon>
          </InputGroup>

          <ToggleGroup
            type="single"
            value={severity}
            onValueChange={(value) =>
              value && dispatch({ type: "filterChanged", patch: { severity: value as "all" | Severity } })
            }
            variant="outline"
            size="sm"
            spacing={0}
          >
            {(
              [
                ["all", t("All")],
                ["critical", t("Critical")],
                ["high", t("High")],
                ["medium", t("Medium")],
                ["low", t("Low")],
              ] as const
            ).map(([val, label]) => (
              <ToggleGroupItem key={val} value={val} aria-label={t("Filter by {label} severity", { label })}>
                {label}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>

          <Select
            value={status}
            onValueChange={(v) => dispatch({ type: "filterChanged", patch: { status: v as "all" | FindingStatus } })}
          >
            <SelectTrigger size="sm" className="w-32" aria-label={t("Status")}>
              <SelectValue placeholder={t("Status")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("All statuses")}</SelectItem>
              {FINDING_STATUSES.map((st) => (
                <SelectItem key={st} value={st}>
                  {statusMeta("finding", st).label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={reportState}
            onValueChange={(v) =>
              dispatch({ type: "filterChanged", patch: { reportState: v as "all" | FindingReportState } })
            }
          >
            <SelectTrigger size="sm" className="w-40" aria-label={t("Report stage")}>
              <SelectValue placeholder={t("Report stage")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("All report stages")}</SelectItem>
              {FINDING_REPORT_STATES.map((st) => (
                <SelectItem key={st} value={st}>
                  {REPORT_STATE_META[st].label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={verificationStatus}
            onValueChange={(v) =>
              dispatch({ type: "filterChanged", patch: { verificationStatus: v as "all" | VerificationStatus } })
            }
          >
            <SelectTrigger size="sm" className="w-48" aria-label={t("Verification")}>
              <SelectValue placeholder={t("Verification")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("All verification states")}</SelectItem>
              {VERIFICATION_STATUSES.map((st) => (
                <SelectItem key={st} value={st}>
                  {VERIFICATION_META[st].label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select value={vulnclass} onValueChange={(v) => dispatch({ type: "filterChanged", patch: { vulnclass: v } })}>
            <SelectTrigger size="sm" className="w-40" aria-label={t("Vulnerability type")}>
              <SelectValue placeholder={t("Vulnerability type")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("All types")}</SelectItem>
              {vulnclass !== "all" && !stats.vulnclasses.includes(vulnclass) && (
                <SelectItem value={vulnclass}>{vulnclass}</SelectItem>
              )}
              {stats.vulnclasses.map((vc) => (
                <SelectItem key={vc} value={vc}>
                  {vc}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select value={task} onValueChange={(v) => dispatch({ type: "filterChanged", patch: { task: v } })}>
            <SelectTrigger size="sm" className="w-48" aria-label={t("AutoAi run")}>
              <SelectValue placeholder={t("AutoAi run")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("All AutoAi runs")}</SelectItem>
              <SelectItem value={UNASSIGNED_TASK}>{t("Unlinked / AutoAi run deleted")}</SelectItem>
              {task !== "all" &&
                task !== UNASSIGNED_TASK &&
                !(stats.tasks ?? []).some((option) => String(option.id) === task) && (
                  <SelectItem value={task}>{t("AutoAi run #{id}", { id: task })}</SelectItem>
                )}
              {(stats.tasks ?? []).map((option) => {
                const id = String(option.id);
                const label = option.name || option.description || t("AutoAi run #{id} (deleted)", { id });
                return (
                  <SelectItem key={id} value={id}>
                    <span className="flex w-full items-center gap-2">
                      <span className="max-w-[14rem] truncate" title={label}>
                        {label}
                      </span>
                      <span className="inline-flex items-center gap-1 text-muted-foreground tabular-nums">
                        <BugIcon className="size-3.5" aria-hidden="true" />
                        {option.count}
                      </span>
                    </span>
                  </SelectItem>
                );
              })}
            </SelectContent>
          </Select>

          <Select
            value={sort}
            onValueChange={(v) => dispatch({ type: "filterChanged", patch: { sort: v as "severity" | "time" } })}
          >
            <SelectTrigger size="sm" className="w-36" aria-label={t("Sort findings")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="severity">{t("By severity")}</SelectItem>
              <SelectItem value="time">{t("By time")}</SelectItem>
            </SelectContent>
          </Select>

          <div className="ms-auto flex items-center gap-3">
            {selectedIds.size > 0 && (
              <div className="flex items-center gap-2">
                <span className="text-xs text-muted-foreground tabular-nums">
                  {t("{count} selected", { count: selectedIds.size })}
                </span>
                <Select
                  value=""
                  onValueChange={(v) => {
                    if (v) void applyBulkStatus(v as FindingStatus);
                  }}
                  disabled={bulkBusy}
                >
                  <SelectTrigger size="sm" className="w-40" aria-label={t("Set the status of the selected findings")}>
                    <SelectValue placeholder={bulkBusy ? t("Updating…") : t("Set status")} />
                  </SelectTrigger>
                  <SelectContent>
                    {FINDING_STATUSES.map((st) => (
                      <SelectItem key={st} value={st}>
                        {statusMeta("finding", st).label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Select
                  value=""
                  onValueChange={(v) => {
                    if (v) void applyBulkReportState(v as FindingReportState);
                  }}
                  disabled={bulkBusy}
                >
                  <SelectTrigger
                    size="sm"
                    className="w-44"
                    aria-label={t("Set the report stage of the selected findings")}
                  >
                    <SelectValue placeholder={bulkBusy ? t("Updating…") : t("Set report stage")} />
                  </SelectTrigger>
                  <SelectContent>
                    {FINDING_REPORT_STATES.map((st) => (
                      <SelectItem key={st} value={st}>
                        {REPORT_STATE_META[st].label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}
            <Button size="sm" variant="outline" onClick={() => dispatch({ type: "exportOpened" })}>
              <DownloadIcon /> {t("Export")}
            </Button>
          </div>
        </div>

        {view === "flat" && flatListCard}

        {view === "asset" && (
          <div className="grid min-h-0 items-start gap-4 lg:grid-cols-[20rem_minmax(0,1fr)] xl:grid-cols-[24rem_minmax(0,1fr)]">
            <Card className="gap-0 py-3 lg:sticky lg:top-4">
              <CardContent className="flex flex-col px-3">
                {assetTreeQuery.isError && (
                  <div className="py-3">
                    <ReadErrorNotice error={assetTreeQuery.error} onRetry={() => void assetTreeQuery.refetch()} />
                  </div>
                )}
                {assetTreeQuery.isFetching && !assetTree && (
                  <div className="flex min-h-36 items-center justify-center">
                    <Spinner />
                  </div>
                )}
                {assetTree && (!assetTreeQuery.isError || assetTree.nodes.length > 0) && (
                  <AssetTree
                    nodes={assetTree.nodes}
                    selected={assetScope}
                    onSelect={setAssetScope}
                    loading={assetTreeQuery.isFetching}
                    truncated={Boolean(assetTree.truncated)}
                    droppedKinds={assetTree.dropped_kinds ?? []}
                    findingTotal={assetTree.finding_total}
                    onRefresh={() => void assetTreeQuery.refetch()}
                  />
                )}
              </CardContent>
            </Card>
            <div className="flex min-w-0 flex-col gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-1 text-sm text-muted-foreground">
                <button
                  type="button"
                  className={cn("hover:text-foreground", assetScope === null && "font-medium text-foreground")}
                  onClick={() => setAssetScope(null)}
                >
                  {t("All assets")}
                </button>
                {assetPath.map((node) => (
                  <React.Fragment key={node.key}>
                    <ChevronRightIcon className="size-3.5 shrink-0" aria-hidden="true" />
                    <button
                      type="button"
                      className={cn(
                        "max-w-[16rem] truncate hover:text-foreground",
                        node.key === assetScope && "font-medium text-foreground",
                      )}
                      title={node.label}
                      onClick={() => setAssetScope(node.key)}
                    >
                      {node.display}
                    </button>
                  </React.Fragment>
                ))}
                <span className="ms-auto shrink-0 text-xs tabular-nums">
                  {t("{count} in total", { count: flatTotal })}
                </span>
              </div>
              {flatListCard}
            </div>
          </div>
        )}

        {view === "grouped" && (
          <div className="flex flex-col gap-3">
            {groupsQuery.isError && (
              <ReadErrorNotice error={groupsQuery.error} onRetry={() => void groupsQuery.refetch()} />
            )}
            {groups.map((group) => {
              const key = findingGroupKey(group);
              const groupOpen = expandedGroups.has(key);
              return (
                <Card key={key} className="gap-0 py-0">
                  <CardHeader className="px-4 py-3">
                    <div className="flex min-w-0 flex-wrap items-center gap-3">
                      <button
                        type="button"
                        className="flex min-w-0 flex-1 items-center gap-3 text-start"
                        aria-expanded={groupOpen}
                        onClick={() => dispatch({ type: "groupToggled", key: key, open: !expandedGroups.has(key) })}
                      >
                        <ChevronRightIcon
                          className={cn(
                            "size-4 shrink-0 text-muted-foreground transition-transform",
                            groupOpen && "rotate-90",
                          )}
                        />
                        <div className="flex min-w-0 flex-col gap-1">
                          <CardTitle className="truncate text-sm">
                            {group.task_id === null
                              ? t("Unlinked / AutoAi run deleted")
                              : group.task_name
                                ? t("{name} (AutoAi run #{id})", { name: group.task_name, id: group.task_id })
                                : t("AutoAi run #{id}", { id: group.task_id })}
                          </CardTitle>
                          <CardDescription className="truncate" title={group.task_description}>
                            {group.task_description || t("Source AutoAi run unavailable")}
                          </CardDescription>
                        </div>
                      </button>
                      <div className="flex flex-wrap items-center gap-2">
                        {group.task_status && <StatusBadge domain="task" value={group.task_status} dot />}
                        {SEVERITIES.map((level) => {
                          const count = group[level];
                          if (count === 0) return null;
                          return (
                            <span key={level} className="inline-flex items-center gap-1">
                              <StatusBadge domain="severity" value={level} dot />
                              <span className="text-xs tabular-nums text-muted-foreground">{count}</span>
                            </span>
                          );
                        })}
                        <span className="text-xs tabular-nums text-muted-foreground">
                          {formatShortDateTime(group.last_found_at, { seconds: false })}
                        </span>
                        {group.task_id !== null && (
                          <Button size="icon-sm" variant="ghost" asChild>
                            <Link
                              href={`/function/tasks/detail?id=${encodeURIComponent(group.task_id)}`}
                              aria-label={t("View AutoAi run #{id}", { id: group.task_id })}
                            >
                              <ArrowUpRightIcon />
                            </Link>
                          </Button>
                        )}
                      </div>
                    </div>
                  </CardHeader>
                  {groupOpen && (
                    <FindingGroupFindings
                      groupKey={key}
                      groupPage={groupPages[key] ?? DEFAULT_GROUP_PAGE}
                      filterQuery={filterQuery}
                      onPageChange={(next) => dispatch({ type: "groupPageChanged", key, ...next })}
                      rowProps={rowProps}
                    />
                  )}
                </Card>
              );
            })}
            {groups.length === 0 && !groupsQuery.isError && (
              <Card>
                <CardContent className="py-12 text-center text-sm text-muted-foreground">
                  {groupsQuery.data ? (
                    t("No matching findings.")
                  ) : (
                    <div className="flex items-center justify-center">
                      <Spinner />
                    </div>
                  )}
                </CardContent>
              </Card>
            )}
            {(groupsQuery.data || groupTotal > 0) && (
              <TablePagination
                page={page}
                pageSize={pageSize}
                total={groupTotal}
                onPageChange={(nextPage) =>
                  dispatch({ type: "groupPagination", action: { type: "pagination/pageChanged", page: nextPage } })
                }
                onPageSizeChange={(nextPageSize) => {
                  dispatch({ type: "groupPagination", action: { type: "pagination/sizeChanged", size: nextPageSize } });
                }}
                pageSizeOptions={[5, 10, 20]}
              />
            )}
          </div>
        )}
      </div>

      {retestFinding?.finding_id ? (
        <FindingRetestDialog
          key={retestFinding.finding_id}
          findingId={retestFinding.finding_id}
          findingName={retestFinding.name || retestFinding.vulnclass || retestFinding.summary}
          onStarted={(retest) => {
            const findingId = retestFinding.finding_id;
            if (!findingId || retest.conversation_id == null || !["pending", "running"].includes(retest.status)) return;
            const active: ActiveFindingRetest = {
              id: retest.id,
              finding_id: findingId,
              conversation_id: retest.conversation_id,
              status: retest.status === "pending" ? "pending" : "running",
            };
            void markRetestStarted(active);
          }}
          onClose={() => setRetestFinding(null)}
        />
      ) : null}

      <Dialog
        open={deepenFinding !== null}
        onOpenChange={(open) => {
          if (open || deepening) return;
          dispatch({ type: "deepenClosed" });
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Deepen exploitation")}</DialogTitle>
            <DialogDescription className="break-words">
              {t(
                "A priority-10 worker intent will be created in the original AutoAi run #{id} to run secondary verification based on this vulnerability:",
                { id: deepenFinding?.task_id ?? "" },
              )}{" "}
              {deepenFinding?.name || deepenFinding?.vulnclass || deepenFinding?.summary}
            </DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="finding-deepen-description">{t("Exploitation description")}</FieldLabel>
              <Textarea
                id="finding-deepen-description"
                value={deepen.description}
                onChange={(event) => dispatch({ type: "deepenDescriptionChanged", description: event.target.value })}
                maxLength={4000}
                placeholder={t(
                  "Describe the exploitation path to verify, boundary conditions, targets, or expected evidence",
                )}
                disabled={deepening}
              />
              <FieldDescription className="flex justify-between gap-3">
                <span>{t("The new intent inherits this vulnerability's asset anchors.")}</span>
                <span className="shrink-0 tabular-nums">{deepen.description.length} / 4000</span>
              </FieldDescription>
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                dispatch({ type: "deepenClosed" });
              }}
              disabled={deepening}
            >
              {t("Cancel")}
            </Button>
            <Button onClick={submitDeepen} disabled={deepening || !deepen.description.trim()}>
              {deepening && <Spinner data-icon="inline-start" />}
              {t("Create deepen intent")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={exportDialog.open}
        onOpenChange={(open) => dispatch({ type: "exportDialogChanged", patch: { open } })}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Export findings")}</DialogTitle>
            <DialogDescription>
              {t("Choose the export scope and format; the browser downloads the file automatically once generated.")}
            </DialogDescription>
          </DialogHeader>

          <div className="flex flex-col gap-5 py-1">
            <div className="flex flex-col gap-2">
              <span className="text-xs text-muted-foreground">{t("Export scope")}</span>
              <RadioGroup
                value={exportDialog.scope}
                onValueChange={(v) => dispatch({ type: "exportDialogChanged", patch: { scope: v as ExportScope } })}
              >
                <label htmlFor="export-scope-filtered" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-scope-filtered" value="filtered" />{" "}
                  {t("Export the current filter results ({count} items)", { count: filteredTotal })}
                </label>
                <label htmlFor="export-scope-all" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-scope-all" value="all" /> {t("Export all")}
                </label>
                <label
                  htmlFor="export-scope-selected"
                  className={cn("flex items-center gap-2 text-sm", selectedIds.size === 0 && "text-muted-foreground")}
                >
                  <RadioGroupItem id="export-scope-selected" value="selected" disabled={selectedIds.size === 0} />
                  {t("Export the {count} selected items", { count: selectedIds.size })}
                </label>
              </RadioGroup>
            </div>

            <div className="flex flex-col gap-2">
              <span className="text-xs text-muted-foreground">{t("Export format")}</span>
              <RadioGroup
                value={exportDialog.format}
                onValueChange={(v) => dispatch({ type: "exportDialogChanged", patch: { format: v as ExportFormat } })}
              >
                <label htmlFor="export-format-md-single" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-md-single" value="md-single" />{" "}
                  {t("Markdown summary report (a single .md file)")}
                </label>
                <label htmlFor="export-format-md-zip" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-md-zip" value="md-zip" />{" "}
                  {t("Markdown per finding (one .md per vulnerability, packaged as .zip)")}
                </label>
                <label htmlFor="export-format-csv" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-csv" value="csv" /> {t("CSV table (.csv)")}
                </label>
                <label htmlFor="export-format-json" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-json" value="json" /> JSON (.json)
                </label>
              </RadioGroup>
            </div>
          </div>

          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => dispatch({ type: "exportDialogChanged", patch: { open: false } })}
              disabled={exporting}
            >
              {t("Cancel")}
            </Button>
            <Button
              onClick={() => exportFindings.mutate()}
              disabled={exporting || (exportDialog.scope === "selected" && selectedIds.size === 0)}
            >
              <DownloadIcon /> {exporting ? t("Exporting…") : t("Export")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
