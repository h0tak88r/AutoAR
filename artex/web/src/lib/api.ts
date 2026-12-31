import type { LLMCachePolicy, LLMPolicyInput, SignInOffer, SignInToSave } from "@/lib/types";
// Real backend client. Paths are relative to the engine's /hunt/api (AutoAR's own /api for the hunt* calls).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import { t } from "@/i18n";
import { ApiError, apiFetch, autoarFetch, errorMessage } from "@/lib/api-fetch";
import { getToken, goToLogin } from "@/lib/auth";
import { withBasePath } from "@/lib/base-path";
import type { ChatMention } from "@/lib/chat-mentions";
import { shouldUseChunkedUpload, type UploadOptions, uploadFilesChunked } from "@/lib/chunked-upload";
import {
  findingPoCBundlePath,
  findingVerifyReplayPath,
  type PoCDownloadFormat,
  pocDownloadFilename,
} from "@/lib/finding-poc";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle } from "@/lib/mock/handler";
import { SSEStream } from "@/lib/sse";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentModel,
  AgentModels,
  AgentTrigger,
  AnsweredBlocker,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  Audit,
  BatchCategoryItem,
  BatchControlItem,
  Blocker,
  BrowserHunt,
  BrowserLink,
  ChatAttachment,
  ChatBridge,
  ChatBridgeIdentity,
  CommandRecord,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageFrontierReport,
  CoverageGraphData,
  CoverageProfile,
  DailyTokenBucket,
  DeleteTaskOptions,
  DeleteTaskResult,
  Edge,
  EvidenceBodyPreview,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Finding,
  FindingAssetTree,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingReportState,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  FrontierKey,
  HuntAccountFile,
  HuntAccountsRead,
  HuntInbox,
  HuntProgram,
  HuntProgramDetail,
  HuntProgramRef,
  HuntSchedule,
  HuntSignups,
  HuntTaskInput,
  HuntTestAccount,
  HuntWhen,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  JudgeConfig,
  JudgeUsage,
  ListedModel,
  LLMModelLimits,
  LLMPoolStatus,
  LLMProfile,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  MCPServer,
  MCPTool,
  MissingSkill,
  ModelChoice,
  ModelTokenStat,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  OwnProgram,
  PoCBundleResponse,
  PromptVar,
  PromptVersion,
  ProxyPoolEntry,
  RunBrowser,
  SessionTokenUsage,
  Settings,
  Severity,
  SharedBrowserAction,
  SharedBrowserInput,
  SharedBrowserStatus,
  SkillCall,
  SkillItem,
  SSProject,
  SSTask,
  Stats,
  TamperDryRunRequest,
  TamperDryRunResult,
  TamperHook,
  TamperHookInput,
  TamperHooksListResp,
  TamperHookVersion,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskCredential,
  TaskCredentialInput,
  TaskEgressGrant,
  TaskGoal,
  TaskLLMResolutions,
  TaskNode,
  TaskScopeRow,
  TaskTemplate,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHARExportMeta,
  TrafficHARImportResult,
  TrafficHost,
  TrafficReplayRequest,
  TrafficReplayResult,
  TrafficResp,
  TrafficStreamDirection,
  TrafficStreamPage,
  UsageStats,
  UserRole,
  VerifyReplayRequest,
  VerifyReplayResponse,
  WorkingAgents,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

// Combined file data per attachment upload; matches maxChatUpload in server/chatupload.go.
const MAX_CHAT_UPLOAD_BYTES = 512 * 1024 * 1024;

export { ApiError, ForbiddenError } from "@/lib/api-fetch";

export const TARGET_GATE_POSTURE_REFRESH_EVENT = "artex:target-gate-posture-refresh";

function changesTargetGatePosture(method: string | undefined, path: string): boolean {
  if (method === "POST" && path === "/tasks") return true;
  if (method === "PATCH" && /^\/tasks\/[^/]+$/.test(path)) return true;
  if (method === "DELETE" && /^\/tasks\/[^/]+$/.test(path)) return true;
  if (method === "PATCH" && /^\/tasks\/[^/]+\/goals\/[^/]+$/.test(path)) return true;
  if (method === "POST") {
    return (
      /^\/tasks\/[^/]+\/(?:control|goals)$/.test(path) ||
      /^\/tasks\/[^/]+\/intents\/(?:[^/]+\/rerun|rerun-blocked)$/.test(path) ||
      /^\/exploration\/findings\/[^/]+\/deepen$/.test(path)
    );
  }
  return false;
}

async function sendJSON(send: typeof apiFetch, path: string, init?: RequestInit): Promise<Response> {
  const r = await send(path, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `${init?.method ?? "GET"} ${path}: ${r.status}`), r.status);
  }
  return r;
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) {
    const result = await mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
    if (typeof window !== "undefined" && changesTargetGatePosture(init?.method, path)) {
      window.dispatchEvent(new Event(TARGET_GATE_POSTURE_REFRESH_EVENT));
    }
    return result;
  }
  const r = await sendJSON(apiFetch, path, init);
  // The global posture banner reads the committed state immediately after task
  // changes, including the target-gate switch supplied by the task UI.
  if (typeof window !== "undefined" && changesTargetGatePosture(init?.method, path)) {
    window.dispatchEvent(new Event(TARGET_GATE_POSTURE_REFRESH_EVENT));
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// autoar calls AutoAR's own API (path without /api) and returns its JSON.
async function autoar<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", `/autoar${path}`, init?.body ?? null);
  const r = await sendJSON(autoarFetch, path, init);
  // As http() does for /tasks: the form may have switched the hunt's target gate off.
  if (typeof window !== "undefined" && path === "/hunt/engine/tasks") {
    window.dispatchEvent(new Event(TARGET_GATE_POSTURE_REFRESH_EVENT));
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// sseUrl builds the URL of an SSE stream; path starts with /api/. Streams are
// same-origin like every other request. NEXT_PUBLIC_SSE_BASE replaces the /hunt
// prefix, for example "http://localhost:8787" to read from an engine directly.
// openSSE sends the token in the Authorization header, never in the URL.
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# ARTEX Penetration Test Report — Acme Corp

## Overview
- Scope: acme.com (incl. www / admin / api / shop / vpn subdomains)
- Confirmed findings: 6 (High 3 · Medium 3 · Low 2)
- Engine mode: exploring

## Key findings
1. **[High] Default admin credentials** admin.acme.com admin/admin123 → full backend takeover.
2. **[High] SQL injection** www.acme.com/search?q= → can read the acme_prod database.
3. **[High] IDOR** api.acme.com/v1/orders?id= → can read other users' orders without authorization (incl. phone numbers/addresses).
4. **[Medium] Reflected XSS**, **exposed .git source**, **login without rate limiting**.

## Recommendations
- Enforce admin password changes + enable MFA and ban default credentials.
- Parameterize search endpoint queries and encode output.
- Add object-level authorization checks to the API (IDOR) and rotate to a strong JWT secret.

> (demo) This report is generated from mock data for UI demonstration only.`;
}

export function sseUrl(path: string): string {
  const base = process.env.NEXT_PUBLIC_SSE_BASE;
  return base ? `${base}${path}` : withBasePath(path);
}

export function openSSE(path: string): SSEStream {
  return new SSEStream(sseUrl(path), getToken, goToLogin);
}

// browserQuery names the browser of a run in the /browser requests; "" is the shared one.
export function browserQuery(id: string): string {
  return id ? `?id=${encodeURIComponent(id)}` : "";
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams serializes the findings page filters into a query string. List /
// groups / asset tree / export all share this one copy; add new filters only here (the backend parses only this one too).
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.reportState && q.reportState !== "all") p.set("report_state", q.reportState);
  if (q.verificationStatus && q.verificationStatus !== "all") p.set("verification_status", q.verificationStatus);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  if (q.company) p.set("company", q.company);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  if (filter.decided_by) query.set("decided_by", filter.decided_by);
  return query.toString();
}

// readBodyCapped reads a response body into chunks, or cancels it and returns
// null once it passes maxBytes: a body sent without Content-Length, or a file
// that grew after it was listed, is never loaded whole.
async function readBodyCapped(r: Response, maxBytes: number): Promise<Uint8Array<ArrayBuffer>[] | null> {
  const chunks: Uint8Array<ArrayBuffer>[] = [];
  if (!r.body) return chunks;
  const reader = r.body.getReader();
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return chunks;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
}

// Task egress view: the allowlist the per-task proxy enforces and the recent decisions read from its
// audit file. Degraded reads stay 200 (empty entries, scope_error), so every field is optional at runtime.
export type TaskEgressEntry = {
  task_id: string;
  ts: string;
  host: string;
  port: number;
  resolved_ip: string;
  protocol: string;
  decision: string;
  bytes: number;
};

export type TaskEgressView = {
  sandbox_mode: string;
  domains: string[] | null;
  cidrs: string[] | null;
  allow_rule_count: number;
  scope_error: string;
  audit_written: boolean;
  audit_size: number;
  audit_mtime: string;
  entries: TaskEgressEntry[] | null;
  entries_truncated: boolean;
};

// World model (jepa) view of a task: the panel-wide service status plus this task's counters,
// calibration and latest surprises (newest first, at most 20). Always 200; mode "off" is the default.
export type TaskJepaCounters = {
  observed: number;
  advised: number;
  pruned_noop: number;
  pruned_block: number;
  surprises: number;
  suppressed: number;
};

export type TaskJepaStatus = {
  mode: string;
  recording: boolean;
  service: string;
  last_error?: string;
  failures: number;
  model?: string;
  trained: boolean;
  timeout_ms: number;
  transitions_written: number;
  transitions_dropped: number;
  exchanges_dropped: number;
  totals: TaskJepaCounters;
};

export type TaskJepaCalibration = {
  compared: number;
  noop_hit: number;
  noop_miss: number;
  noop_false: number;
  block_hit: number;
  block_miss: number;
  block_false: number;
  uncertainty_sum: number;
  surprise_sum: number;
};

export type TaskJepaSurprise = {
  id: number;
  created_at: string;
  asset_id: number | null;
  actor: string;
  endpoint: string;
  exchange_id: string;
  code: string;
  surprise: number;
  uncertainty: number;
  node_id: number | null;
};

export type TaskJepaView = {
  status: TaskJepaStatus;
  counters: TaskJepaCounters;
  calibration: TaskJepaCalibration;
  surprises: TaskJepaSurprise[];
};

type ProfileReload = { active_profile_reload?: "applied" | "inactive" | "failed" };

// Encodes each segment of the file name, or the browser would cut it at # or ?.
const skillFilePath = (skill: string, file: string) =>
  `/skills/${skill}/files/${file.split("/").map(encodeURIComponent).join("/")}`;

export const api = {
  previewLLMPolicy: (input: LLMPolicyInput) => post<LLMCachePolicy>("/llm/policy", input),
  // Backend application version (injected via ldflags at release, default "dev").
  // build.commit fills in the source revision for local builds, so the top bar
  // can show `dev (abc1234)` instead of a version that identifies nothing.
  // isolation: result of the startup agent isolation self-test; "degraded" shows a banner on every page.
  health: () =>
    get<{
      ok: boolean;
      service: string;
      version: string;
      build?: {
        version: string;
        commit?: string;
        go_version?: string;
        build_time?: string;
        modified?: boolean;
      };
      latest_version?: string;
      isolation?: { mode: "isolated" | "degraded"; reason?: string };
      scope_guard?: boolean; // hunts are kept to their scope below the agents
    }>("/health"),
  targetGatePosture: (signal?: AbortSignal) =>
    http<{
      ungated_unfinished_tasks: number;
      explicit_opt_out_tasks: number;
      turbo_unfinished_tasks?: number; // absent on an older backend; read as 0
      observed_at: string;
    }>("/target-gate/posture", { signal }),

  // ---- signed-in user ----
  me: () => get<{ username: string; role: UserRole }>("/me"),

  // ---- AutoAR: programs and tasks started from one ----
  huntPrograms: (q: string, signal?: AbortSignal) =>
    autoar<{ programs: HuntProgram[] }>(`/hunt/engine/programs?${new URLSearchParams({ q, limit: "20" })}`, {
      signal,
    }).then((r) => arr(r.programs)),
  huntProgram: (platform: string, handle: string, signal?: AbortSignal) =>
    autoar<HuntProgramDetail>(`/hunt/engine/programs/${encodeURIComponent(platform)}/${encodeURIComponent(handle)}`, {
      signal,
    }).then((r) => ({
      ...r,
      in_scope: arr(r.in_scope),
      out_of_scope: arr(r.out_of_scope),
      policy_notes: arr(r.policy_notes),
      limits: arr(r.limits),
    })),
  addOwnProgram: (program: OwnProgram) =>
    autoar<HuntProgramRef>("/programs/own", { method: "POST", body: JSON.stringify(program) }).then(
      ({ platform, handle, name }) => ({ platform, handle, name }),
    ),
  huntTestAccounts: (platform: string, handle: string, signal?: AbortSignal) =>
    autoar<{ accounts: HuntTestAccount[] }>(
      `/hunt/engine/test-accounts?${new URLSearchParams({ platform, program: handle })}`,
      { signal },
    ).then((r) => arr(r.accounts)),
  // With check the file is only read. Only accounts for sites in the program's scope are taken.
  importHuntAccounts: (
    program: HuntProgramRef,
    file: HuntAccountFile,
    how: { check: true } | { site: string },
  ): Promise<HuntAccountsRead> =>
    autoar<Partial<HuntAccountsRead>>("/test-accounts/import", {
      method: "POST",
      body: JSON.stringify({
        text: file.text,
        file: file.name,
        platform: program.platform,
        program: program.handle,
        hunt: true,
        ...how,
      }),
    }).then((r) => ({
      rows: arr(r.rows),
      ids: arr(r.ids),
      skipped: arr(r.skipped),
      left_out: arr(r.left_out),
      needs_site: r.needs_site ?? 0,
    })),
  // The saved accounts that the hunt does not have yet, and adding one of them to it.
  savedTaskAccounts: (id: string) =>
    autoar<{ accounts: HuntTestAccount[] }>(`/hunt/engine/tasks/${id}/test-accounts`).then((r) => arr(r.accounts)),
  addSavedTaskAccount: (id: string, account: number) =>
    autoar(`/hunt/engine/tasks/${id}/test-accounts`, { method: "POST", body: JSON.stringify({ id: account }) }),
  // How many accounts the hunt may still make, and 5 more for it.
  huntSignups: (id: string) => autoar<HuntSignups>(`/hunt/engine/signups/${id}`),
  allowMoreSignups: (id: string) => autoar<HuntSignups>(`/hunt/engine/signups/${id}/more`, { method: "POST" }),
  // The person's own browsers that keep the hunt signed in, and the extension that links them.
  browserLinks: (hunt: BrowserHunt) =>
    autoar<{ links: BrowserLink[] }>(`/hunt/engine/browser-links?${new URLSearchParams({ ...hunt })}`).then((r) =>
      arr(r.links).map((link) => ({ ...link, sites: arr(link.sites) })),
    ),
  newBrowserLinkCode: (hunt: BrowserHunt) =>
    autoar<{ code: string; expires_at: string }>("/hunt/engine/browser-links", {
      method: "POST",
      body: JSON.stringify("task" in hunt ? { task: Number(hunt.task) } : hunt),
    }),
  deleteBrowserLink: (id: BrowserLink["id"]) =>
    autoar<void>(`/hunt/engine/browser-links/${encodeURIComponent(id)}`, { method: "DELETE" }),
  downloadBrowserLink: async () => {
    if (MOCK) return;
    const r = await autoarFetch("/browser-link/extension");
    if (!r.ok) throw new Error(await errorMessage(r, t("Download failed: {error}", { error: r.status })));
    const url = URL.createObjectURL(await r.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = "autoar-browser-link.zip";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  huntInbox: (platform: string, handle: string, signal?: AbortSignal): Promise<HuntInbox> =>
    autoar<Partial<HuntInbox>>(`/hunt/engine/signups?${new URLSearchParams({ platform, handle })}`, { signal }).then(
      (r) => ({
        mailboxes: arr(r.mailboxes),
        address: r.address ?? "",
        addresses: arr(r.addresses),
        all_mail: r.all_mail === true,
        missing: arr(r.missing),
      }),
    ),

  agentModels: (): Promise<AgentModels> =>
    autoar<Partial<AgentModels>>("/hunt/engine/agent-models").then((r) => ({
      agents: arr(r.agents),
      providers: arr(r.providers),
    })),
  providerModels: (provider: string) =>
    autoar<{ models: ListedModel[] }>(`/hunt/engine/agent-models/${encodeURIComponent(provider)}`).then((r) =>
      arr(r.models),
    ),
  setAgentModel: (agent: string, choice: ModelChoice) =>
    autoar<{ agent: AgentModel; note: string }>(`/hunt/engine/agent-models/${encodeURIComponent(agent)}`, {
      method: "PUT",
      body: JSON.stringify(choice),
    }),

  // ---- tasks ----
  // A long goal is an excerpt here (goal_truncated); task() has the full text.
  tasks: (companyId: number | null = null) =>
    get<{ tasks: Task[]; active: string }>(`/tasks?goal=excerpt${companyId ? `&company=${companyId}` : ""}`).then(
      (r) => ({
        tasks: arr(r.tasks),
        active: r.active ?? "",
      }),
    ),
  // IDs of the tasks whose full goal contains the query, ignoring case.
  searchTaskGoals: (query: string, signal?: AbortSignal) =>
    http<{ ids: string[] | null }>(`/tasks/search?q=${encodeURIComponent(query)}`, { signal }).then((r) => arr(r.ids)),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  huntSchedule: (id: number) =>
    autoar<{ schedules: HuntSchedule[] }>("/hunt/engine/schedules").then((r) => {
      const schedule = arr(r.schedules).find((s) => s.id === id);
      if (!schedule) throw new Error(t("It was deleted"));
      return schedule;
    }),
  // With a program the request goes to AutoAR, which adds the scope and the hunting rules.
  // when = AutoAR keeps it and starts it then.
  createTask: (
    input: {
      name?: string;
      categoryId?: number;
      description: string;
      goal: string;
      llmProfileIds?: number[];
      llmRotate?: boolean;
      sourceTaskIds?: string[];
      companyIds?: number[];
      timeoutSeconds?: number;
      seedFirstIntent?: boolean;
      planHeartbeatSeconds?: number;
      coverageEnabled?: boolean;
      taskMode?: "goal" | "coverage" | "ctf";
      coverageProfile?: CoverageProfile;
      interceptRules?: AssetInterceptRuleInput[];
      credentials?: TaskCredentialInput[];
      targetGate?: boolean; // omitted = backend default (on for scoped tasks); false = explicit opt-out
      turbo?: boolean; // omitted = off
      autoOpenHosts?: boolean; // omitted = off
      noAccounts?: boolean; // omitted = off
      bugHunt?: boolean; // false = Pentest
    },
    program?: HuntTaskInput,
    when?: HuntWhen | null,
  ) => {
    const body = {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      llm_rotate: input.llmRotate ?? false,
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = the backend normalizes to the default 600 (10min)
      coverage_enabled: input.coverageEnabled ?? true, // on by default; false disables the asset coverage feature
      task_mode: input.taskMode, // undefined is dropped by JSON.stringify: backend defaults to "goal"
      coverage_profile: input.taskMode === "coverage" ? input.coverageProfile : undefined,
      intercept_rules: input.interceptRules ?? [], // task-level asset interception rules
      credentials: input.credentials ?? [], // test accounts declared at creation; an empty password = the agent generates and records it (#3)
      target_gate: input.targetGate, // undefined is dropped by JSON.stringify: the backend then defaults it on for scoped tasks
      turbo: input.turbo, // undefined is dropped by JSON.stringify, so an untouched form sends the same payload as before
      auto_open_hosts: input.autoOpenHosts,
      no_accounts: input.noAccounts,
      bug_hunt: input.bugHunt,
      ...program,
    };
    type Created = { id: string; path?: string };
    if (when) {
      const { id, ...time } = when;
      return autoar<Created>(`/hunt/engine/schedules${id ? `/${id}` : ""}`, {
        method: id ? "PATCH" : "POST",
        body: JSON.stringify({ ...time, payload: body }),
      });
    }
    return program
      ? autoar<Created>("/hunt/engine/tasks", { method: "POST", body: JSON.stringify(body) })
      : post<Created>("/tasks", body);
  },
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  updateTask: (id: string, input: { name?: string; pinned?: boolean }) => patch<Task>(`/tasks/${id}`, input),
  setTaskTargetGate: (id: string, targetGate: boolean) => patch<Task>(`/tasks/${id}`, { target_gate: targetGate }),
  setTaskTurbo: (id: string, turbo: boolean) => patch<Task>(`/tasks/${id}`, { turbo }),
  setTaskAutoOpenHosts: (id: string, on: boolean) => patch<Task>(`/tasks/${id}`, { auto_open_hosts: on }),
  setTaskNoAccounts: (id: string, on: boolean) => patch<Task>(`/tasks/${id}`, { no_accounts: on }),
  setTaskBugHunt: (id: string, on: boolean) => patch<Task>(`/tasks/${id}`, { bug_hunt: on }),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  taskCredentials: (id: string) => get<TaskCredential[]>(`/tasks/${id}/credentials`).then((r) => arr(r)),
  addTaskCredential: (id: string, input: TaskCredentialInput) =>
    post<TaskCredential>(`/tasks/${id}/credentials`, input),
  deleteTaskCredential: (id: string, cid: number) => del(`/tasks/${id}/credentials/${cid}`),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // omitting categoryId / undefined = move out of the category (the backend receives null)
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules" | "program">,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules" | "program">>,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number, llmRotate?: boolean) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      llm_rotate: boolean;
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
      llm_rotate: llmRotate,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume" | "resume_planning") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  extendTask: (id: string, seconds: number) =>
    post<{
      id: string;
      added_seconds: number;
      timeout_seconds: number;
      deadline_at: number;
      remaining_seconds: number;
    }>(`/tasks/${id}/extend`, { seconds }),
  // ---- the browsers of the runs, and the shared browser (Function → Browser) ----
  runBrowsers: () =>
    get<{ shared: boolean; items: RunBrowser[] }>("/browser/list").then((r) => ({ ...r, items: arr(r.items) })),
  browserStatus: (id: string) =>
    get<SharedBrowserStatus>(`/browser/status${browserQuery(id)}`).then((s) => ({ ...s, tabs: arr(s.tabs) })),
  browserStart: () => post<SharedBrowserStatus>("/browser/start"),
  browserControl: (id: string, action: SharedBrowserAction, target?: string) =>
    post<SharedBrowserStatus>(`/browser/control${browserQuery(id)}`, { action, target: target ?? "" }),
  browserInput: (id: string, events: SharedBrowserInput[]) =>
    post<void>(`/browser/input${browserQuery(id)}`, { events }),
  browserSignIn: (id: string) => get<SignInOffer>(`/browser/sign-in${browserQuery(id)}`),
  browserSaveSignIn: (id: string, signIn: SignInToSave) =>
    post<{ ok: boolean; login: string }>(`/browser/sign-in${browserQuery(id)}`, signIn),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => http<TaskArchive>(`/task-archives/${id}`, { cache: "no-store" }),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // cancel only: soft (default, soft delete, intent set to deleted + deletion reason recorded) | hard (real delete, cascades to exclusive descendants).
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${encodeURIComponent(taskId)}/intents/${encodeURIComponent(intentId)}/control`, {
      action,
      reason: reason ?? "",
      mode: mode ?? "soft",
    }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${encodeURIComponent(taskId)}/intents/${encodeURIComponent(intentId)}/messages`, {
      message,
      request_id: requestId,
    }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // Rerun an intent that did not succeed (blocked/exhausted/stopped): set back to open, and a worker re-claims and reruns it from scratch.
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // Batch-rerun every blocked intent of this task (one-click retry all when a single network/LLM outage blocked several).
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  taskBlockers: (taskId: string) =>
    get<{ items: Blocker[] | null; answered?: AnsweredBlocker[] | null }>(
      `/tasks/${encodeURIComponent(taskId)}/blockers`,
    ).then((r) => ({ blockers: arr(r.items), answered: arr(r.answered) })),
  // What a person did about a blocker. saved = the hunt stands still and gets it with its next run.
  // open is one host of the blocker, and the others keep waiting for a click; open_hosts are all that
  // the person opens of them. closed says why one of them did not open.
  answerBlocker: (
    taskId: string,
    node: string,
    answer: string,
    notNeeded: boolean,
    more: { open?: string; open_hosts?: string[]; attachments?: ChatAttachment[]; reopen?: boolean } = {},
  ) =>
    post<{ id: string; saved: boolean; closed?: Record<string, string>; reopened?: boolean }>(
      `/tasks/${encodeURIComponent(taskId)}/blockers/${encodeURIComponent(node)}`,
      {
        answer,
        not_needed: notNeeded,
        ...more,
      },
    ),
  // Open a blocker again without a new answer, so a person may answer it anew.
  reopenBlocker: (taskId: string, node: string) =>
    post<{ id: string; saved: boolean; reopened: boolean }>(
      `/tasks/${encodeURIComponent(taskId)}/blockers/${encodeURIComponent(node)}`,
      { reopen: true },
    ),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // Asset test coverage (rough estimate, for reference): share of in-scope assets touched by facts + total/tested per type.
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // whether the asset coverage feature is on; when false the other fields are zero values
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
      // coverage ledger (absent when the feature is off): gaps = open items; an unexamined class is never clean
      gaps?: { kind: string; surface?: string; risk_area: string; vector?: string }[];
      completeness?: { complete: boolean; state: string; caveat: string };
      frontier?: CoverageFrontierReport;
    }>(`/tasks/${id}/coverage`),
  // Asset coverage graph: every in-scope asset + root-domain/company nodes used for connection, with tested/in_scope.
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  // Active-SLAM coverage frontier (coverage mode): state counts + top uncovered cells.
  taskCoverageFrontier: (id: string, limit = 50) =>
    get<CoverageFrontierReport>(`/tasks/${encodeURIComponent(id)}/coverage/frontier?limit=${limit}`),
  // Operator waiver for open coverage frontier cells (requires a non-empty reason).
  waiveTaskCoverageFrontier: (id: string, cells: FrontierKey[], reason: string) =>
    post<{ waived: number; frontier: CoverageFrontierReport }>(`/tasks/${encodeURIComponent(id)}/coverage/waive`, {
      cells,
      reason,
    }),
  // Global llm_usage aggregate (the dashboard's new token view): totals per profile + daily buckets.
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),
  // ---- Goal management (overview) ----
  // All goals of this task (text/vulnclass/state).
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  // Manually add a goal: write it into the graph, notify the planner, revive the task.
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // Manually edit goal text (and vulnclass): notify the planner it changed "from old to new", revive the task.
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // Operator waiver: settle an OPEN goal as abandoned with a recorded reason (server refuses other states).
  waiveGoal: (id: string, goalId: string, reason: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { state: "abandoned", reason }),
  // Manually delete a goal (hard delete): notify the planner; deleting does not revive the task.
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- Operation constraints management (overview) ----
  // All operation constraints of this task (allow/deny).
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // Add a constraint (no planner notification; the next planning round reads it naturally).
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // Edit a constraint (text + allow/deny).
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // Delete a constraint.
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- Task-level asset interception/allow rules (overview) ----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // Test scope list of this task (including scopes inherited from source tasks).
  taskScope: (id: string) => get<{ scope: TaskScopeRow[]; egress: TaskEgressGrant[] }>(`/tasks/${id}/scope`),
  // Enforced sandbox egress allowlist + recent proxy decisions of this task (degraded reads stay 200).
  taskEgress: (id: string) => get<TaskEgressView>(`/tasks/${id}/egress`),
  // World model status, counters, calibration and latest surprises of this task (read-only, always 200).
  taskJepa: (id: string) => get<TaskJepaView>(`/tasks/${id}/jepa`),
  // Manually add one test scope row (kind=company/root_domain/subdomain/exact_host/ip/cidr/icp/keyword; optional port 1..65535).
  addTaskScope: (id: string, kind: string, value: string, reason?: string, port?: number) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, {
      kind,
      value,
      ...(port !== undefined && port > 0 ? { port } : {}),
      reason,
    }),
  // Delete one test scope row of this task.
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  // Intents / facts / findings of an asset within this task (for the coverage graph node drawer).
  taskAssetRefs: (id: string, assetId: number) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "", signal?: AbortSignal) =>
    http<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`, { signal }),
  workspaceRead: (path: string, signal?: AbortSignal) =>
    http<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`, { signal }),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[], options?: UploadOptions) => {
    const totalSize = files.reduce((total, file) => total + file.size, 0);
    if (totalSize > MAX_CHAT_UPLOAD_BYTES) {
      throw new Error(t("Files exceed the 512 MiB upload limit (combined size)."));
    }
    if (MOCK) return { uploaded: files.length };
    if (shouldUseChunkedUpload(files, options?.threshold)) {
      const results = await uploadFilesChunked<{ uploaded: number }>(
        { target: "workspace", path: dir },
        files,
        options,
      );
      return { uploaded: results.reduce((sum, r) => sum + (r.uploaded ?? 1), 0) };
    }
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const r = await apiFetch(`/workspace/upload?path=${encodeURIComponent(dir)}`, {
      method: "POST",
      body: fd,
    });
    if (!r.ok) throw new Error(t("Upload failed: {error}", { error: r.status }));
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    if (MOCK) {
      blob = new Blob([`(demo) Sample download content of ${path}.`], { type: "text/plain" });
    } else {
      const r = await apiFetch(`/workspace/download?path=${encodeURIComponent(path)}`);
      if (!r.ok) throw new Error(t("Download failed: {error}", { error: r.status }));
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },
  // Loads a workspace image for the preview sheet, or null when it is larger
  // than maxBytes. The Blob takes `type` from the caller's image allow-list,
  // not the server's guess, so a file that really holds HTML never becomes a
  // same-origin page if its object URL is opened in a tab.
  workspaceImage: async (path: string, type: string, maxBytes: number, signal?: AbortSignal) => {
    if (MOCK) throw new Error(t("Binary file; online preview/editing is not supported."));
    const r = await apiFetch(`/workspace/download?path=${encodeURIComponent(path)}`, { signal });
    if (!r.ok) throw new Error(await errorMessage(r, t("Download failed: {error}", { error: r.status })));
    if (Number(r.headers.get("Content-Length")) > maxBytes) {
      await r.body?.cancel();
      return null;
    }
    const chunks = await readBodyCapped(r, maxBytes);
    return chunks && new Blob(chunks, { type });
  },
  // Loads up to the last maxBytes of a workspace file with a suffix Range
  // request on the download route, or null when the server sent more than
  // that (it ignored the range).
  workspaceTail: async (path: string, maxBytes: number, signal?: AbortSignal) => {
    if (MOCK) throw new Error(t("File too large for online preview/editing."));
    const r = await apiFetch(`/workspace/download?path=${encodeURIComponent(path)}`, {
      signal,
      headers: { Range: `bytes=-${maxBytes}` },
    });
    if (!r.ok) throw new Error(await errorMessage(r, t("Download failed: {error}", { error: r.status })));
    const chunks = await readBodyCapped(r, maxBytes);
    return chunks && new Uint8Array(await new Blob(chunks).arrayBuffer());
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0, companyId: number | null = null) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?type=${type}&limit=${limit}&offset=${offset}${companyId ? `&company_id=${companyId}` : ""}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0, companyId: number | null = null) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}${companyId ? `&company_id=${companyId}` : ""}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: number[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (company + asset scope; the single source of ownership) ----
  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string, company?: string) => {
    const p = new URLSearchParams();
    if (task) p.set("task", task);
    if (company) p.set("company", company);
    const qs = p.toString();
    return get<Finding[]>(`/exploration/findings${qs ? `?${qs}` : ""}`).then(arr);
  },
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingAssetTree fetches the left-side tree of the "by asset" view: only assets with
  // findings and their ancestors, nodes carrying subtree aggregate counts. Not paginated — the tree is a navigation structure, fetched in one go.
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),
  findingStats: (company?: string) =>
    get<FindingStats>(`/exploration/findings/stats${company ? `?company=${encodeURIComponent(company)}` : ""}`),
  // exportFindings triggers the findings page export and downloads the file. scope=selected
  // sends ids (a finding_id list); scope=filtered sends the current filters (the FindingQuery filter fields); scope=all ignores filters.
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const r = await apiFetch(`/exploration/findings/export?${p.toString()}`);
    if (!r.ok) throw new Error(t("Export failed: {error}", { error: r.status }));
    const blob = await r.blob();
    // Prefer the backend's Content-Disposition for the filename; fall back to a default name.
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const response = await apiFetch(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: t("Download failed") }));
      throw new Error(error.error ?? t("Download failed"));
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  // Vulnerability lineage: the subgraph (nodes + edges) from the vulnerability node back to the task's initial node.
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingReportState: (id: string, report_state: FindingReportState) =>
    patch<Finding>(`/exploration/findings/${id}`, { report_state }),
  // Bulk triage: one transaction server-side, with a per-id result. Unknown ids
  // come back as found=false instead of failing the whole batch.
  bulkSetFindingStatus: (ids: string[], status: FindingStatus) =>
    post<{ updated: number; missing: number; results: { id: number; found: boolean; changed: boolean }[] }>(
      "/exploration/findings/bulk-status",
      { ids: ids.map(Number), status },
    ),
  bulkSetFindingReportState: (ids: string[], report_state: FindingReportState) =>
    post<{ updated: number; missing: number; results: { id: number; found: boolean; changed: boolean }[] }>(
      "/exploration/findings/bulk-report-state",
      { ids: ids.map(Number), report_state },
    ),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // Save a vulnerability's name/class/severity in one call (inline edit in the findings list); only present fields are sent.
  updateFinding: (
    id: string,
    fields: {
      name?: string;
      vulnclass?: string;
      severity?: Severity;
      status?: FindingStatus;
      report_state?: FindingReportState;
      cvss_vector?: string; // canonical CVSS v3.1 base vector; "" clears it
    },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // Delete a vulnerability: removes the findings record + the source exploration node (gone from the findings list, the task findings tab, and the exploration graph together).
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  findingPoCBundle: (id: string, contextTask?: string) =>
    get<PoCBundleResponse>(findingPoCBundlePath(id, "json", contextTask)),
  downloadFindingPoC: async (id: string, format: PoCDownloadFormat, contextTask?: string) => {
    const path = findingPoCBundlePath(id, format, contextTask);
    let blob: Blob;
    let filename: string;
    if (MOCK) {
      const res = await mockHandle<{ content: string | Uint8Array<ArrayBuffer>; mime: string; filename: string }>(
        "GET",
        path,
      );
      blob = new Blob([res.content], { type: res.mime });
      filename = res.filename || pocDownloadFilename(id, format);
    } else {
      const r = await apiFetch(path);
      if (!r.ok) {
        throw new ApiError(await errorMessage(r, t("Download failed: {error}", { error: r.status })), r.status);
      }
      blob = await r.blob();
      filename = pocDownloadFilename(id, format, r.headers.get("Content-Disposition"));
    }
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    return { filename };
  },
  verifyFindingReplay: (id: string, req: VerifyReplayRequest, contextTask?: string) =>
    post<VerifyReplayResponse>(findingVerifyReplayPath(id, contextTask), req),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) => get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  // The agents that work on a task right now, and the task's status.
  workingAgents: (task: string) =>
    // The page asks every few seconds and waits for each answer, so a dead connection must end by itself.
    http<WorkingAgents>(`/exploration/agents${tq(task)}`, { signal: AbortSignal.timeout(15_000) }).then((r) => ({
      ...r,
      agents: arr(r.agents),
    })),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  // Broadcast board: exploration nodes paginated by creation order on the server (newest first by default).
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; latest?: boolean; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.latest) q.set("latest", "1");
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      taskId?: string;
      body?: string;
      path?: string;
      status?: string;
      rewritten?: string;
      respMin?: string;
      respMax?: string;
      /** Inclusive RFC 3339 capture bounds. */
      since?: string;
      until?: string;
      sort?: string;
      order?: string;
      company?: number | null;
      signal?: AbortSignal;
    } = {},
  ) =>
    http<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.taskId ? `&task_id=${encodeURIComponent(opts.taskId)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.rewritten && opts.rewritten !== "all" ? `&rewritten=${encodeURIComponent(opts.rewritten)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.since ? `&since=${encodeURIComponent(opts.since)}` : "") +
        (opts.until ? `&until=${encodeURIComponent(opts.until)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : "") +
        (opts.company ? `&company=${opts.company}` : ""),
      { signal: opts.signal },
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  // One page of a WebSocket/SSE exchange's messages, in order.
  trafficStream: (id: string, offset = 0, limit = 50, direction: TrafficStreamDirection = "") =>
    get<TrafficStreamPage>(
      `/traffic/stream?exchange=${encodeURIComponent(id)}&offset=${offset}&limit=${limit}${direction ? `&direction=${direction}` : ""}`,
    ),
  // Raw bytes of one stored blob (a full message payload or an oversized body).
  // The JSON-only `get` cannot carry binary, hence the direct fetch.
  trafficBlob: async (hash: string) => {
    if (MOCK) throw new Error(t("Blob download is not available in mock mode"));
    const r = await apiFetch(`/traffic/blob?hash=${encodeURIComponent(hash)}`);
    if (!r.ok) throw new Error(t("Blob download failed: {error}", { error: r.status }));
    return new Uint8Array(await r.arrayBuffer());
  },
  // Re-sends an edited request through the proxy (bypasses capture rewrite rules
  // unless req.apply_rules is true). Errors carry the HTTP status (ApiError):
  // 413 body too large, 502 proxy/upstream, 503 capture off, 504 timeout.
  trafficReplay: async (req: TrafficReplayRequest) => {
    if (MOCK) throw new Error(t("Replay is not available in mock mode"));
    return post<TrafficReplayResult>(`/traffic/replay`, {
      ...req,
      apply_rules: Boolean(req.apply_rules),
    });
  },
  // Runs the configured traffic retention sweep once and reports how many
  // exchanges were deleted. 400 when retention is disabled (0 days).
  trafficPrune: () => post<{ deleted: number }>(`/traffic/retention/run`, {}),
  // Imports a raw HAR 1.2 JSON document into the traffic store.
  trafficImportHAR: async (rawJSON: string): Promise<TrafficHARImportResult> => {
    if (MOCK) throw new Error(t("HAR import is not available in mock mode"));
    return http<TrafficHARImportResult>(`/traffic/import/har`, {
      method: "POST",
      body: rawJSON,
    });
  },
  // Exports filtered traffic as a HAR 1.2 file download and returns truncation metadata.
  trafficExportHAR: async (
    opts: {
      host?: string;
      method?: string;
      q?: string;
      taskId?: string;
      body?: string;
      path?: string;
      status?: string;
      rewritten?: string;
      respMin?: string;
      respMax?: string;
      /** Inclusive RFC 3339 capture bounds. */
      since?: string;
      until?: string;
      company?: number | null;
    } = {},
  ): Promise<TrafficHARExportMeta> => {
    if (MOCK) throw new Error(t("HAR export is not available in mock mode"));
    const qs = new URLSearchParams();
    if (opts.host) qs.set("host", opts.host);
    if (opts.method && opts.method !== "all") qs.set("method", opts.method);
    if (opts.q) qs.set("q", opts.q);
    if (opts.taskId) qs.set("task_id", opts.taskId);
    if (opts.body) qs.set("body", opts.body);
    if (opts.path) qs.set("path", opts.path);
    if (opts.status && opts.status !== "all") qs.set("status", opts.status);
    if (opts.rewritten && opts.rewritten !== "all") qs.set("rewritten", opts.rewritten);
    if (opts.respMin) qs.set("resp_min", opts.respMin);
    if (opts.respMax) qs.set("resp_max", opts.respMax);
    if (opts.since) qs.set("since", opts.since);
    if (opts.until) qs.set("until", opts.until);
    if (opts.company) qs.set("company", String(opts.company));
    const suffix = qs.toString();
    const r = await apiFetch(`/traffic/export/har${suffix ? `?${suffix}` : ""}`);
    if (!r.ok) {
      let msg = String(r.status);
      try {
        const payload = (await r.json()) as { error?: unknown };
        if (typeof payload.error === "string" && payload.error.trim()) msg = payload.error.trim();
      } catch {
        // Keep status fallback.
      }
      throw new ApiError(t("HAR export failed: {error}", { error: msg }), r.status);
    }
    const blob = await r.blob();
    const exported = Number(r.headers.get("X-ARTEX-HAR-Exported") ?? "0") || 0;
    const matched = Number(r.headers.get("X-ARTEX-HAR-Matched") ?? "0") || 0;
    const truncated = r.headers.get("X-ARTEX-HAR-Truncated") === "true";
    const truncatedReason = r.headers.get("X-ARTEX-HAR-Truncated-Reason") ?? undefined;
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = "artex-traffic.har";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objectUrl);
    return { exported, matched, truncated, truncatedReason };
  },
  trafficHosts: (signal?: AbortSignal) => http<{ hosts: TrafficHost[] }>(`/traffic/hosts`, { signal }),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- capture-proxy constrained Go tampering hooks (P4.2, admin-only) ----
  trafficHooks: () => get<TamperHooksListResp>(`/traffic/hooks`),
  createTrafficHook: (body: TamperHookInput) => post<TamperHook>(`/traffic/hooks`, { ...body, enabled: false }),
  updateTrafficHook: (id: number, body: TamperHookInput) => put<TamperHook>(`/traffic/hooks/${id}`, body),
  deleteTrafficHook: (id: number) => del<{ deleted: boolean }>(`/traffic/hooks/${id}`),
  toggleTrafficHook: (id: number, enabled: boolean) => post<TamperHook>(`/traffic/hooks/${id}/toggle`, { enabled }),
  trafficHookVersions: (id: number) => get<{ versions: TamperHookVersion[] }>(`/traffic/hooks/${id}/versions`),
  rollbackTrafficHook: (id: number, version: number) => post<TamperHook>(`/traffic/hooks/${id}/rollback`, { version }),
  dryRunTrafficHook: (body: TamperDryRunRequest) => post<TamperDryRunResult>(`/traffic/hooks/dry-run`, body),

  // ---- app settings (runtime toggles) ----
  dnslogSettings: () =>
    get<{ enabled: boolean; server: string; domain: string; token_set: boolean }>(`/settings/dnslog`),
  setDNSLogSettings: (value: { enabled: boolean; server: string; domain: string; token?: string }) =>
    put<{ enabled: boolean; server: string; domain: string; token_set: boolean }>(`/settings/dnslog`, value),
  testDNSLog: () => post<{ ok: boolean }>(`/settings/dnslog/test`, {}),
  ssrfVerification: () => get<{ url: string }>(`/settings/ssrf-verification`),
  setSSRFVerification: (url: string) => put<{ url: string }>(`/settings/ssrf-verification`, { url }),
  settings: () => get<Settings>(`/settings`),
  // A read that must reach the server, never the HTTP cache.
  settingsFresh: (signal?: AbortSignal) => http<Settings>(`/settings`, { cache: "no-store", signal }),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),
  noiseStatus: () => get<import("@/lib/types").NoiseStatus>(`/settings/noise`),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
    keenable_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),
  // Fetch a public endpoint through the given (or, when masked, the saved) global proxy. Saves nothing.
  testGlobalProxy: (global_proxy: string) =>
    post<{ ok: boolean; error?: string; latency_ms?: number; ip?: string }>(`/settings/global-proxy/test`, {
      global_proxy,
    }),

  // ---- Proxy pool (#545): stored candidates for the global proxy ----
  // Addresses are write-only: entries come back with address masked. On update, omit address to keep it.
  proxyPool: (signal?: AbortSignal) =>
    http<{ entries: ProxyPoolEntry[] }>(`/proxy-pool`, { signal }).then((r) => arr(r.entries)),
  proxyPoolCreate: (body: { label: string; address: string; enabled?: boolean }) =>
    post<ProxyPoolEntry>(`/proxy-pool`, body),
  proxyPoolUpdate: (id: number, body: { label?: string; address?: string; enabled?: boolean }) =>
    patch<ProxyPoolEntry>(`/proxy-pool/${id}`, body),
  proxyPoolDelete: (id: number) => del<{ deleted: number }>(`/proxy-pool/${id}`),
  // Makes the entry the global proxy. The answer's applied reports each best-effort step.
  proxyPoolActivate: (id: number) => post<ProxyPoolEntry>(`/proxy-pool/${id}/activate`),
  // Checks the stored entry (never an address from the request) and stores the result on it.
  proxyPoolCheck: (id: number) => post<ProxyPoolEntry>(`/proxy-pool/${id}/check`),

  // ---- Vulnerability IM push ----
  // Channels are multi-instance resources (several bots of the same kind, each with its own
  // filter rules), so they form their own group instead of the flat settings key/value store.
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: () => get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH semantics: submit only the fields to change. Passing a masked config value back as-is means "keep the current value".
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // Send a test message synchronously; on failure the backend returns the channel's raw error for configuration troubleshooting.
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),

  // ---- Inbound chat bridge ----
  // One bridge per chat app kind. PUT semantics: omitted fields keep their stored value, and a masked
  // config value sent back as-is keeps the stored secret.
  chatBridges: () => get<ChatBridge[]>(`/chat-bridges`).then(arr),
  chatBridgeSave: (
    kind: string,
    payload: {
      enabled?: boolean;
      config?: Record<string, unknown>;
      allowed_chats?: string[];
      allowed_users?: string[];
      share_text?: boolean;
    },
  ) => put<ChatBridge>(`/chat-bridges/${encodeURIComponent(kind)}`, payload),
  // Asks the chat app which bot the stored token belongs to; sends no message.
  chatBridgeTest: (kind: string) =>
    post<{ ok: boolean; bot: ChatBridgeIdentity; latency_ms: number }>(
      `/chat-bridges/${encodeURIComponent(kind)}/test`,
    ),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const r = await apiFetch(`/report${tq(task)}`);
    if (!r.ok) throw new Error(t("Report failed: {error}", { error: r.status }));
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // Option 1, file upload: lands in the session/task working directory uploads/, returning a relative path the agent can Read.
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[], options?: UploadOptions) => {
    const totalSize = files.reduce((total, file) => total + file.size, 0);
    if (totalSize > MAX_CHAT_UPLOAD_BYTES) {
      throw new Error(t("Files exceed the 512 MiB upload limit (combined size)."));
    }
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    if (shouldUseChunkedUpload(files, options?.threshold)) {
      const results = await uploadFilesChunked<{ attachment: ChatAttachment }>(
        { target: "chat", scope, id },
        files,
        options,
      );
      return { attachments: results.map((r) => r.attachment) };
    }
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const r = await apiFetch(`/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, {
      method: "POST",
      body: fd,
    });
    if (!r.ok) throw new Error(t("Upload failed: {error}", { error: `${r.status} ${await r.text()}` }));
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testSavedLLMProfile: (profile_id: number) =>
    post<{ ok: boolean; error?: string; request_timeout_seconds?: number; latency_ms?: number; model?: string }>(
      "/llm/test",
      { profile_id },
    ),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // test with the profile's real streaming mode so "streaming works, non-streaming does not" never leaks into conversations
    session_header_key?: string, // omitted keeps the saved setting; explicit empty disables a legacy custom header
    user_agent = "", // non-empty = the test overrides the User-Agent header with this value
    custom_headers = "",
    max_tokens_field?: string, // ""=max_tokens | "max_completion_tokens"; omitted = the stored profile's choice
    affinity?: Pick<LLMProfile, "session_header_mode" | "session_recovery_mode" | "prompt_cache_key_mode">,
    extra_body?: string, // JSON object merged into OpenAI Responses requests; omitted = use the stored profile's value
    request_timeout_seconds?: number, // 0 = inherit server limits, -1 = no timeout; omitted = use the stored profile's value
  ) =>
    // reply = the model's actual reply (truncated); the backend marks a profile that replies with nothing as failed
    post<{
      ok: boolean;
      error?: string;
      latency_ms?: number;
      model?: string;
      reply?: string;
      request_timeout_seconds?: number;
      policy?: { platform: string; session_header: string; prompt_cache_key: boolean; recover_session: boolean };
    }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
      user_agent,
      custom_headers,
      max_tokens_field,
      ...affinity,
      extra_body,
      request_timeout_seconds,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    // Cost ledger, EUR per 1M tokens; 0 = unset. Sent on every save, which rewrites all four.
    price_input_per_m?: number;
    price_output_per_m?: number;
    price_cache_read_per_m?: number;
    price_cache_write_per_m?: number;
    thinking_type?: string; // ""(not sent)|"disabled"|"enabled"
    reasoning_effort?: string; // ""(not sent)|"low"|"medium"|"high"|"xhigh"|"max"
    priority?: number; // pool order position; higher is used first
    pool_exclude?: boolean; // true = not a failover target
    streaming?: boolean; // true (default) = streaming | false = non-streaming
    max_tokens?: number; // output cap per reply; 0 = not sent, the server default decides
    max_tokens_field?: string; // ""=max_tokens (default) | "max_completion_tokens" (openai format only)
    request_timeout_seconds?: number; // 0 = inherit server limits, -1 = no timeout, >0 = seconds
    extra_body?: string; // JSON object merged into top-level OpenAI Responses requests
    session_header_mode?: LLMProfile["session_header_mode"];
    session_recovery_mode?: LLMProfile["session_recovery_mode"];
    prompt_cache_key_mode?: LLMProfile["prompt_cache_key_mode"];
    session_header_key?: string; // custom name; mode selects automatic/custom/off, legacy explicit empty disables
    user_agent?: string; // non-empty = override the User-Agent header on every request; "" = keep the default UA
    custom_headers?: string; // static Bedrock gateway headers; values are write-only
    clear_custom_headers?: boolean;
    retry?: LLMRetryOverride; // this profile's retry override; all zeros = follow the global retry policy
  }) => post<ProfileReload & { id: number; request_timeout_seconds?: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<ProfileReload & { ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  reloadActiveLLMProfile: () => post<ProfileReload>("/llm/profiles/reload"),
  // The pool chain's actual order + each profile's breaker state.
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // Clear the breaker so the next call retries this profile immediately; no id = clear all.
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // Global retry policy (count + interval for each of the five layers). All zeros = built-in defaults everywhere.
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number) =>
    post<{ ok: boolean; error?: string; models?: string[]; limits?: Record<string, LLMModelLimits> }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  updateConversation: (id: number, input: { title?: string; pinned?: boolean; turbo?: boolean }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  setConversationTurbo: (id: number, turbo: boolean) => patch<Conversation>(`/conversations/${id}`, { turbo }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?since=${since}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore })),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // Wrap-up prompt (the settlement prompt for timeout/step exhaustion); an empty prompt
  // clears the override and uses the built-in default; omitting max_turns leaves it untouched, passing 0 uses the built-in default turn count
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // Task-level timeout wrap-up prompt (worker/planner only); an empty prompt clears the override and uses the built-in default
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (custom agents only)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null; // number = bound; null = unbound (follow task/global); omitted = untouched
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),

  // ---- tools (built-in tool catalog) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: {
    key?: string;
    kind: string;
    exec: Record<string, unknown>;
    params: Record<string, unknown>;
  }) => post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),

  // ---- asset sync (ScopeSentry data source) ----
  ssStatus: () =>
    get<{ exists: boolean; configured: boolean; enabled: boolean; reachable: boolean; url?: string; tools: string[] }>(
      "/sync/scopesentry/status",
    ),
  ssDatasource: (body: { url?: string; api_key?: string }) =>
    post<{ id: number; enabled: boolean }>("/sync/scopesentry/datasource", body),
  ssProjects: (page = 1, size = 50, search = "") =>
    get<{ projects: SSProject[]; tag: Record<string, number> }>(
      `/sync/scopesentry/projects?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ projects: arr(r.projects), tag: r.tag ?? {} })),
  ssTasks: (page = 1, size = 50, search = "") =>
    get<{ tasks: SSTask[] }>(
      `/sync/scopesentry/tasks?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => arr(r.tasks)),
  ssSync: (body: {
    dimension: "project" | "task";
    targets: string[];
    asset_types: string[];
    create_company?: boolean;
    page_size?: number;
  }) =>
    post<{
      synced: Record<string, number>;
      companies: string[] | null;
      warnings: string[] | null;
      errors: string[] | null;
    }>("/sync/scopesentry/sync", body),

  // ---- skills (file system) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. already exists / missing SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const r = await apiFetch(`/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || t("Upload failed ({status})", { status: r.status }));
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(skillFilePath(name, file)).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(skillFilePath(name, file), { content }),
  // Fails when the file already exists; writeSkillFile would overwrite it.
  createSkillFile: (name: string, file: string) =>
    put<{ ok: boolean }>(skillFilePath(name, file), { content: "", create: true }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(skillFilePath(skill, path)),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill, by name) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),

  // ---- asset intercept rules (asset interception: global blocklist) ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  // How many approvals wait, without their (large) contents.
  interceptPendingCount: () => get<{ count: number }>("/intercept/pending/count").then((r) => r.count),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied", allowEgress = false) =>
    post<{ ok: boolean; egress_granted?: string[]; egress_error?: string }>(`/intercept/pending/${id}/decide`, {
      decision,
      ...(allowEgress ? { allow_egress: true } : {}),
    }),
  // 200 even on partial failure: each id carries its own ok/error.
  // allow_egress writes task scope only for target approvals in this batch.
  interceptBatchDecide: (ids: number[], decision: "allowed" | "denied", allowEgress = false) =>
    post<import("@/lib/types").InterceptBatchDecideResult>("/intercept/pending/batch-decide", {
      ids,
      decision,
      ...(allowEgress ? { allow_egress: true } : {}),
    }),
  // No body: the server derives the rule from the stored request, which stays pending.
  interceptAlwaysAllow: (id: number) =>
    post<{ rule: InterceptRule; created: boolean }>(`/intercept/pending/${id}/always-allow`),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTaskPendingSummary: (taskId: string, signal?: AbortSignal) =>
    MOCK
      ? Promise.resolve<import("@/lib/types").InterceptPendingSummary>({ total: 0, agents: [] })
      : http<import("@/lib/types").InterceptPendingSummary>(
          `/intercept/task/${encodeURIComponent(taskId)}/pending-summary`,
          { signal },
        ),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (global tool interception scope) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const r = await apiFetch("/intercept/tool-config");
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const r = await apiFetch("/intercept/tool-config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (model fallback approval, global config) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // Per-tool call counts; reuses the list's task/q filters and stats the whole result set, not the current page.
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  // The model that gave the last answer in a session: a lane of a task, or "conv-<id>". "" when unknown.
  answeredModel: (session: string, task?: string) =>
    get<{ model: string }>(`/llm/answered?session=${encodeURIComponent(session)}${tq(task, "&")}`).then((r) => r.model),
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // Token usage of this task aggregated per model (from the always-on llm_usage metering
  // ledger, exact per call, covering per-agent bindings / pooling / interrupted spend).
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),
};

// mayEnter tells whether the pages may open: with a token, or without one when
// AutoAR runs without a login. The server checks every request itself.
export async function mayEnter(): Promise<boolean> {
  if (getToken()) return true;
  try {
    await api.me();
    return true;
  } catch {
    return false;
  }
}
