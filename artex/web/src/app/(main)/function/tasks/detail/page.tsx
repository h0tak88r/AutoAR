"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArchiveIcon,
  ArrowLeftIcon,
  BrainIcon,
  CheckIcon,
  CircleAlertIcon,
  FolderOpenIcon,
  PauseIcon,
  PlayIcon,
} from "lucide-react";
import { toast } from "sonner";

import { DreamerSettings } from "@/components/dreamer-settings";
import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useBlockers } from "@/hooks/use-blockers";
import { useCurrentUser } from "@/hooks/use-current-user";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { isFramed } from "@/lib/autoar";
import { setVisibleInterval } from "@/lib/polling";
import { isAdmin } from "@/lib/roles";
import type { LLMProfile, Task } from "@/lib/types";

import { QuestionBanner } from "./_components/question-banner";
import { ScopeApprovalBanner } from "./_components/scope-approval-banner";
import { StopReason } from "./_components/stop-reason";
import { linkedSession } from "./_state/session-link";
import { initialTaskDetailState, taskDetailReducer } from "./_state/task-detail.reducer";
import { initTaskLLMControlState, type TaskLLMDraft, taskLLMControlReducer } from "./_state/task-llm-control.reducer";
import { AssetsTab } from "./_tabs/assets-tab";
import { BroadcastTab } from "./_tabs/broadcast-tab";
import { CoverageGraphTab } from "./_tabs/coverage-graph-tab";
import { CredentialsTab } from "./_tabs/credentials-tab";
import { FindingsTab } from "./_tabs/findings-tab";
import { GraphTab } from "./_tabs/graph-tab";
import { InterceptTab } from "./_tabs/intercept-tab";
import { OverviewTab } from "./_tabs/overview-tab";
import { ReportTab } from "./_tabs/report-tab";
import { RetestsTab } from "./_tabs/retests-tab";
import { SessionsTab } from "./_tabs/sessions-tab";

const TABS = [
  { value: "sessions", label: t("Sessions") },
  { value: "overview", label: t("Overview") },
  { value: "graph", label: t("Exploration graph") },
  { value: "broadcast", label: t("Broadcast") },
  { value: "dreamer", label: "Dreamer" },
  { value: "findings", label: t("Findings") },
  { value: "retests", label: t("Retests") },
  { value: "assets", label: t("Test assets") },
  { value: "credentials", label: t("Credentials") },
  { value: "coverage", label: t("Asset coverage") },
  { value: "intercept", label: t("Interception approval") },
  { value: "report", label: t("Report") },
];

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function taskLLMDraft(task: Task): TaskLLMDraft {
  const profileIDs = taskProfileIDs(task);
  return {
    profileIDs,
    rotate: task.llm_rotate ?? false,
    activeProfileID: task.active_llm_profile_id ? String(task.active_llm_profile_id) : (profileIDs[0] ?? ""),
  };
}

function TaskLLMControl({ task, profiles, onUpdated }: { task: Task; profiles: LLMProfile[]; onUpdated: () => void }) {
  const [state, dispatch] = React.useReducer(taskLLMControlReducer, task, (initialTask) =>
    initTaskLLMControlState(taskLLMDraft(initialTask)),
  );
  const { open } = state;
  const saving = state.requests.save.pending;
  const { profileIDs, rotate: llmRotate, activeProfileID } = state.draft;
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // The chain can be edited in any state, terminal included: after the task ends the main agent conversation still uses this chain,
  // and a broken model on it must be replaceable, or a completed task could no longer be interacted with.
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? t("Configuration chain exhausted")
    : task.llm_rotate
      ? t("Worker rotation ({count})", { count: chain.length })
      : (activeProfile?.name ?? (activeID ? t("Config #{id}", { id: activeID }) : t("Follow default config")));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [
    currentLabel,
    activeProfile?.model,
    backupCount > 0 ? t("{count} backups", { count: backupCount }) : "",
  ]
    .filter(Boolean)
    .join(" · ");
  let editorDescription = t(
    "Rotation changes apply to new worker intents. Profile changes apply to subsequent LLM calls; in-flight calls keep their provider. Saving resets exhausted profiles.",
  );
  if (terminal)
    editorDescription = t("The AutoAi run has ended; changes only affect subsequent main agent conversations.");
  let saveLabel = t("Save");
  if (exhausted) saveLabel = t("Save and reset");
  if (saving) saveLabel = t("Saving");

  const syncDraft = React.useCallback(() => {
    dispatch({ type: "draftReset", draft: taskLLMDraft(task) });
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    dispatch({ type: "openChanged", open: next });
    if (next) syncDraft();
  };

  const save = async () => {
    dispatch({ type: "request/started", key: "save" });
    try {
      const result = await api.updateTaskLLMProfiles(
        task.id,
        profileIDs.map(Number),
        activeProfileID ? Number(activeProfileID) : undefined,
        llmRotate,
      );
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${task.id}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0
            ? t("LLM configs updated and {count} quota-blocked intents reopened", { count: result.reopened_intents })
            : t("LLM configs updated"),
        );
      }
      dispatch({ type: "openChanged", open: false });
      onUpdated();
    } catch (error) {
      toast.error(t("Update failed: {error}", { error: (error as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "save" });
    }
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label={t("View or switch the AutoAi run LLM config")}
          title={currentTitle}
        >
          <BrainIcon data-icon="inline-start" />
          <span className="hidden max-w-36 truncate lg:inline">{currentLabel}</span>
          {!task.llm_rotate && backupCount > 0 && (
            <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>
            {task.llm_rotate ? t("AutoAi run LLM config chain · Worker rotation on") : t("AutoAi run LLM config chain")}
          </PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>{t("Configuration chain quota exhausted")}</AlertTitle>
            <AlertDescription>
              {task.llm_failover_reason ??
                t("All selected configs were judged to be out of quota. Saving the chain resets the failure state.")}
            </AlertDescription>
          </Alert>
        )}

        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          rotate={llmRotate}
          onRotateChange={(rotate) => dispatch({ type: "rotateChanged", rotate })}
          onValueChange={(profileIDs) => dispatch({ type: "profileIDsChanged", profileIDs })}
          activeProfileId={activeProfileID}
          onActiveProfileChange={(next) => dispatch({ type: "activeProfileChanged", activeProfileID: next })}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => dispatch({ type: "openChanged", open: false })}
          >
            {t("Close")}
          </Button>
          <Button type="button" size="sm" onClick={save} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [state, dispatch] = React.useReducer(taskDetailReducer, initialTaskDetailState);
  const { task, paused, loaded } = state.detail;
  const [session] = useQueryState("session", "");
  const [approval] = useQueryState("approval", "");
  // The agents at work come first; a link to a session or to a run that asked for an approval opens the chat.
  const [tab, setTab] = useQueryState(
    "tab",
    session || approval ? "sessions" : "graph",
    TABS.map((tab) => tab.value),
  );
  const { pendingSummary, profiles } = state;
  const { blockers, answered, reload: reloadBlockers } = useBlockers(id);
  const waiting: Record<string, number> = { intercept: pendingSummary.total, broadcast: blockers.length };
  const archiving = state.requests.archive.pending;
  const resumingPlanning = state.requests.resumePlanning.pending;

  const admin = isAdmin(useCurrentUser().role);
  React.useEffect(() => {
    if (!admin) return;
    api
      .llmProfiles()
      .then((items) => dispatch({ type: "profilesLoaded", profiles: items }))
      .catch(() => dispatch({ type: "profilesLoaded", profiles: [] }));
  }, [admin]);

  React.useEffect(() => {
    let alive = true;
    let inFlight = false;
    const controller = new AbortController();
    dispatch({ type: "pendingSummaryLoaded", summary: { total: 0, agents: [] } });
    const load = async () => {
      // The initial load and a visibility refresh must not overlap.
      if (inFlight || !alive) return;
      inFlight = true;
      try {
        const summary = await api.interceptTaskPendingSummary(id, controller.signal);
        if (alive) dispatch({ type: "pendingSummaryLoaded", summary });
      } catch {
        // Keep the last snapshot; the next visible poll retries.
      } finally {
        inFlight = false;
      }
    };
    void load();
    const stopPolling = setVisibleInterval(load, 5000);
    return () => {
      alive = false;
      controller.abort();
      stopPolling();
    };
  }, [id]);

  const taskLoadInFlight = React.useRef<string | null>(null);
  const load = React.useCallback(() => {
    if (taskLoadInFlight.current === id) return;
    taskLoadInFlight.current = id;
    Promise.all([api.task(id), api.stats(id).catch(() => null)])
      .then(([task, s]) => {
        if (taskLoadInFlight.current !== id) return;
        const base = { ...task };
        const at = s?.active_task;
        if (at) {
          base.in_flight = at.in_flight;
          base.goals_total = at.goals_total;
          base.goals_met = at.goals_met;
          base.engine_mode = s?.engine_mode ?? at.engine_mode;
          base.paused = at.paused;
        }
        dispatch({ type: "detailChanged", patch: { task: base, paused: at?.paused ?? base.paused ?? false } });
      })
      .catch(() => {
        // Keep the last rendered task state during a transient poll failure.
      })
      .finally(() => {
        if (taskLoadInFlight.current === id) {
          taskLoadInFlight.current = null;
          dispatch({ type: "detailChanged", patch: { loaded: true } });
        }
      });
  }, [id]);
  React.useEffect(() => {
    load();
    const stopPolling = setVisibleInterval(load, 5000);
    return stopPolling;
  }, [load]);

  async function togglePause() {
    if (task && ["done", "failed", "timeout"].includes(task.status)) return;
    const next = !paused;
    try {
      await api.controlTask(id, next ? "pause" : "resume");
      dispatch({ type: "detailChanged", patch: { paused: next } });
      toast.success(next ? t("Exploration paused") : t("Exploration resumed"));
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  // resume_planning clears the planner recovery state of a running task; the
  // server turns it into the full resume for a paused one.
  async function resumePlanning() {
    dispatch({ type: "request/started", key: "resumePlanning" });
    try {
      await api.controlTask(id, "resume_planning");
      dispatch({ type: "detailChanged", patch: { paused: false } });
      toast.success(t("Exploration resumed"));
      load();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "resumePlanning" });
    }
  }

  async function extendTaskTimeout(seconds: number) {
    if (!task || ["done", "failed", "timeout"].includes(task.status)) return;
    try {
      await api.extendTask(id, seconds);
      toast.success(t("AutoAi run extended by +{minutes}m", { minutes: Math.round(seconds / 60) }));
      load();
    } catch (e) {
      toast.error(t("Extend failed: {error}", { error: (e as Error).message }));
    }
  }

  async function archiveTask() {
    if (!task || archiving) return;
    dispatch({ type: "request/started", key: "archive" });
    try {
      await api.archiveTask(task.id);
      toast.success(t("AutoAi run queued for archiving"));
      router.push("/function/tasks");
    } catch (error) {
      toast.error(t("Archive failed: {error}", { error: (error as Error).message }));
      dispatch({ type: "request/finished", key: "archive" });
    }
  }

  // The row of tabs is wider than most screens: keep the open one in sight.
  const tabsRef = React.useRef<HTMLDivElement>(null);
  const hasTask = task !== null;
  // biome-ignore lint/correctness/useExhaustiveDependencies: tab and hasTask say when to look again.
  React.useEffect(() => {
    tabsRef.current?.querySelector("[data-state=active]")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [tab, hasTask]);

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">
          {loaded ? t("AutoAi run {id} was deleted, archived, or does not exist", { id }) : t("Loading…")}
        </p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> {t("Back to AutoAi run list")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const archiveLifecycleEligible = terminal || paused || task.status === "paused";
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued
    ? t("Queued AutoAi runs must be paused first")
    : t("Running AutoAi runs must be paused first");
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = t(
      "The AutoAi run is directly inherited by unarchived run #{id}; archive the dependent run first",
      { id: task.archive_blocked_by_task_id },
    );
  }
  // Planner recovery states worth an operator's eye; a terminal task no longer plans.
  const planning =
    !terminal && task.planning && ["stalled", "retrying", "needs_attention"].includes(task.planning.state)
      ? task.planning
      : null;
  const engineMode = paused ? "paused" : (task.engine_mode ?? "idle");
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = t("Pause");
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? t("Completed") : t("Ended");
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = t("Resume");
  }
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? t("Archive AutoAi run") : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Top fixed area */}
      <header
        ref={publishHeaderHeight}
        className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6"
      >
        {/* Wraps on a phone: AutoAR is used there too, and Pause must stay in reach. */}
        <div className="flex flex-wrap items-center gap-2 sm:flex-nowrap">
          {!isFramed() && <SidebarTrigger className="-ms-1" />}
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <h1 className="min-w-32 flex-1 truncate text-sm font-semibold" title={task.name || task.description}>
            {task.name || task.description}
          </h1>
          <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground sm:inline">
            {task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          {admin && <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />}
          <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
          {planning && (
            <>
              <Tooltip>
                <TooltipTrigger asChild>
                  <span className="inline-flex">
                    <StatusBadge domain="planning" value={planning.state} dot />
                  </span>
                </TooltipTrigger>
                <TooltipContent className="max-w-sm break-words">{planning.reason}</TooltipContent>
              </Tooltip>
              {/* A paused task has the normal resume in the control button. */}
              {!paused && (
                <Button size="sm" variant="outline" onClick={() => void resumePlanning()} disabled={resumingPlanning}>
                  {resumingPlanning ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
                  {t("Resume planning")}
                </Button>
              )}
            </>
          )}
          {/* The task's working files live under tasks/<id> in the shared workspace. */}
          <Tooltip>
            <TooltipTrigger asChild>
              <Button asChild size="icon-sm" variant="ghost">
                <Link
                  href={`/function/workspace?path=${encodeURIComponent(`tasks/${task.id}`)}`}
                  aria-label={t("AutoAi run files")}
                >
                  <FolderOpenIcon />
                </Link>
              </Button>
            </TooltipTrigger>
            <TooltipContent>{t("AutoAi run files")}</TooltipContent>
          </Tooltip>
          {canArchive ? (
            <AlertDialog>
              <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>{t("Archive AutoAi run #{id}?", { id: task.id })}</AlertDialogTitle>
                  <AlertDialogDescription>
                    {t(
                      'The AutoAi run graph, related records, exclusive assets and traffic, working files, and LLM history will be compressed into cold storage. Once archiving completes, restore it from the "Archived" tab of the run list.',
                    )}
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                  <AlertDialogAction onClick={() => void archiveTask()}>{t("Confirm archive")}</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{archiveTrigger}</span>
              </TooltipTrigger>
              <TooltipContent>{archiveDisabledReason}</TooltipContent>
            </Tooltip>
          )}
          {!!task.timeout_seconds && (
            <Button
              size="sm"
              variant="outline"
              onClick={() => void extendTaskTimeout(900)}
              disabled={terminal}
              title={t("Extend AutoAi run timeout by 15 minutes")}
            >
              {t("+15m")}
            </Button>
          )}
          <Button size="sm" variant={controlVariant} onClick={togglePause} disabled={terminal}>
            {controlIcon}
            {controlLabel}
          </Button>
        </div>
        <p className="truncate text-xs text-muted-foreground">{task.goal}</p>
        <StopReason task={task} />
        <QuestionBanner
          taskId={id}
          openSession={tab === "sessions" ? linkedSession(session).key : ""}
          blockersShown={tab === "broadcast"}
        />
        <ScopeApprovalBanner key={id} taskId={id} />
        {/* Tabs */}
        <div ref={tabsRef} className="no-scrollbar min-w-0 overflow-x-auto">
          <TabsList variant="default" className="min-w-max">
            {TABS.map((tabItem) => (
              <TabsTrigger key={tabItem.value} value={tabItem.value}>
                {tabItem.label}
                {waiting[tabItem.value] > 0 && (
                  <span className="ms-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 text-[10px] font-semibold leading-none text-white">
                    {waiting[tabItem.value] > 99 ? "99+" : waiting[tabItem.value]}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        <TabsContent value="sessions" className="mt-0">
          <SessionsTab taskId={id} taskPaused={task?.status === "paused"} pendingIntercepts={pendingSummary.agents} />
        </TabsContent>
        <TabsContent value="overview" className="mt-0">
          <OverviewTab taskId={id} />
        </TabsContent>
        <TabsContent value="graph" className="mt-0">
          <GraphTab
            taskId={id}
            status={paused && !terminal ? "paused" : task.status}
            chainExhausted={task.llm_failover_state === "chain_exhausted"}
            planning={planning}
          />
        </TabsContent>
        <TabsContent value="broadcast" className="mt-0">
          <BroadcastTab
            taskId={id}
            blockers={blockers}
            answered={answered}
            standsStill={paused || terminal || Boolean(task.queued)}
            offerSaved={admin && !terminal}
            onBlockersChanged={reloadBlockers}
          />
        </TabsContent>
        <TabsContent value="dreamer" className="mt-0">
          <DreamerSettings key={id} taskId={id} />
        </TabsContent>
        <TabsContent value="findings" className="mt-0">
          <FindingsTab taskId={id} />
        </TabsContent>
        <TabsContent value="retests" className="mt-0">
          <RetestsTab key={id} taskId={id} />
        </TabsContent>
        <TabsContent value="assets" className="mt-0">
          <AssetsTab taskId={id} />
        </TabsContent>
        <TabsContent value="credentials" className="mt-0">
          <CredentialsTab taskId={id} offerSaved={admin && !terminal} over={terminal} />
        </TabsContent>
        <TabsContent value="coverage" className="mt-0">
          <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
        </TabsContent>
        <TabsContent value="intercept" className="mt-0">
          <InterceptTab taskId={id} />
        </TabsContent>
        <TabsContent value="report" className="mt-0">
          <ReportTab taskId={id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// publishHeaderHeight keeps --task-header-h on the page root equal to the header's
// height. The sessions tab sizes its panes from it: the header grows when a banner
// (scope approval) shows, and a fixed reserve pushed the composer below the screen.
function publishHeaderHeight(header: HTMLElement | null) {
  const root = header?.parentElement;
  if (!header || !root) return;
  const apply = () => root.style.setProperty("--task-header-h", `${header.offsetHeight}px`);
  apply();
  const observer = new ResizeObserver(apply);
  observer.observe(header);
  return () => {
    observer.disconnect();
    root.style.removeProperty("--task-header-h");
  };
}

// Another hunt starts a new page: nothing of the one before may stay above buttons
// that already act on the id in the address.
function TaskDetail() {
  return <TaskDetailInner key={useSearchParams().get("id") ?? ""} />;
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetail />
    </React.Suspense>
  );
}
