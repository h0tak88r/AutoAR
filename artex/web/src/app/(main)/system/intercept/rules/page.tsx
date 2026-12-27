"use client";

import * as React from "react";

import { isCancelledError, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BotIcon, ListFilterIcon, PencilIcon, PlusIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { confirmDelete } from "@/components/autoar-confirm-delete";
import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useCurrentUser } from "@/hooks/use-current-user";
import { useQueryState } from "@/hooks/use-query-state";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { formatTokens } from "@/lib/format";
import { refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useFreshRead, useReadState } from "@/lib/query/use-fresh-read";
import { isAdmin } from "@/lib/roles";
import type { InterceptAction, InterceptRule, JudgeConfig, JudgeDayUsage, Tool } from "@/lib/types";

import { initialInterceptPageState, interceptPageReducer, type RuleForm } from "./_state/intercept-page.reducer";
import { initialJudgeCardState, judgeCardReducer } from "./_state/judge-card.reducer";

// tRich translates a sentence whose {placeholders} are rendered as React nodes (e.g. emphasised spans or code).
function tRich(key: string, nodes: Record<string, React.ReactNode>): React.ReactNode[] {
  return t(key)
    .split(/(\{\w+\})/)
    .map((part, i) => {
      const name = /^\{(\w+)\}$/.exec(part)?.[1];
      // biome-ignore lint/suspicious/noArrayIndexKey: static sentence fragments
      return name && name in nodes ? <React.Fragment key={i}>{nodes[name]}</React.Fragment> : part;
    });
}

// JudgeStat is one stat tile (label + value).
function JudgeStat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border bg-muted/20 px-3 py-2">
      <div className="text-[10px] text-muted-foreground">{label}</div>
      <div className="mt-0.5 text-lg font-semibold tabular-nums">{value}</div>
    </div>
  );
}

// JudgeSparkbars draws a mini bar chart of daily consumption (input+output) over the last N days with plain divs, avoiding a chart library dependency.
function JudgeSparkbars({ daily }: { daily: JudgeDayUsage[] }) {
  const max = Math.max(1, ...daily.map((d) => d.input_tokens + d.output_tokens));
  return (
    <div className="flex h-16 items-end gap-0.5">
      {daily.map((d) => {
        const total = d.input_tokens + d.output_tokens;
        const h = Math.max(2, Math.round((total / max) * 100));
        return (
          <div
            key={d.date}
            title={t("{date} · {calls} calls · {tokens} tokens", {
              date: d.date,
              calls: d.calls,
              tokens: formatTokens(total),
            })}
            className="min-w-[2px] flex-1 rounded-sm bg-violet-500/60 hover:bg-violet-500"
            style={{ height: `${h}%` }}
          />
        );
      })}
    </div>
  );
}

// ---- tool scope ----

// SDK tools are intentionally not seeded into the DB (they apply to every agent
// and have no per-agent binding). We hardcode them here so they still appear in
// the scope dialog.
function sdkTool(key: string, description: string): Tool {
  return { key, system: true, description, schema: {}, agents: [], enabled: true, kind: "builtin" };
}

const SDK_EXEC: Tool[] = [
  sdkTool("Bash", t("Execute commands in a shell")),
  // py_exec is in the DB, but it is listed next to Bash, which gates it too (see gatedWithBash).
  sdkTool("py_exec", t("Run Python code in a persistent session (always included with Bash)")),
  sdkTool("WebFetch", t("Make HTTP/HTTPS requests (with proxy support)")),
  sdkTool("web_search", t("Web search")),
  sdkTool("shell_open", t("Open a persistent PTY interactive session")),
  sdkTool("shell_send", t("Send input to an interactive session")),
  sdkTool("shell_read", t("Read output from an interactive session")),
  sdkTool("shell_close", t("Close an interactive session")),
  sdkTool("shell_list", t("List all interactive sessions")),
];

const SDK_WRITE: Tool[] = [
  sdkTool("Write", t("Write files")),
  sdkTool("Edit", t("Edit files (exact replacement)")),
  sdkTool("MultiEdit", t("Edit files in batch")),
];

// The server adds py_exec to every saved scope that holds Bash.
function gatedWithBash(key: string, enabledTools: ReadonlySet<string>): boolean {
  return key === "py_exec" && enabledTools.has("Bash");
}

const SDK_KEYS = new Set([...SDK_EXEC, ...SDK_WRITE].map((tool) => tool.key));

function groupTools(dbTools: Tool[]) {
  const sys: Tool[] = [],
    custom: Tool[] = [];
  for (const tool of dbTools) {
    if (SDK_KEYS.has(tool.key)) continue; // already covered by hardcoded groups
    if (tool.system) sys.push(tool);
    else custom.push(tool);
  }
  return [
    { label: t("Execution"), tools: SDK_EXEC },
    { label: t("Write/Edit"), tools: SDK_WRITE },
    { label: t("System tools"), tools: sys },
    { label: t("Custom tools"), tools: custom },
  ].filter((g) => g.tools.length > 0);
}

// An argv pattern (JSON array of tokens) shown as a prefix: ["nmap"] -> "nmap *".
function argvLabel(pattern: string): string {
  try {
    const tokens: unknown = JSON.parse(pattern);
    if (Array.isArray(tokens)) return `${tokens.join(" ")} *`;
  } catch {
    // not a JSON array: show the raw pattern
  }
  return pattern;
}

// ---- small components ----

function ActionBadge({ action }: { action: InterceptAction }) {
  if (action === "allow") return <Badge variant="secondary">{t("Allow")}</Badge>;
  if (action === "deny") return <Badge variant="destructive">{t("Block")}</Badge>;
  return (
    <Badge variant="outline" className="border-amber-400 text-amber-600">
      {t("Ask")}
    </Badge>
  );
}

function Field({ label, htmlFor, children }: { label: string; htmlFor: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label htmlFor={htmlFor} className="text-xs font-medium text-muted-foreground uppercase tracking-wide">
        {label}
      </Label>
      {children}
    </div>
  );
}

// ---- LLM fallback judge card ----

const FOLLOW_ACTIVE = "0"; // profile_id 0 = follow the active/default profile

// Members read it, without the model: the profiles are on the LLM page.
function JudgeCard() {
  const admin = isAdmin(useCurrentUser().role);
  const [state, dispatch] = React.useReducer(judgeCardReducer, initialJudgeCardState);
  const { cfg } = state;

  const queryClient = useQueryClient();
  const configQuery = useQuery({ queryKey: queryKeys.interceptGetJudgeConfig(), queryFn: api.interceptGetJudgeConfig });
  const profilesQuery = useQuery({ queryKey: queryKeys.llmProfiles(), queryFn: api.llmProfiles, enabled: admin });
  const profiles = profilesQuery.data ?? [];
  const profilesSeen = useReadState(queryKeys.llmProfiles()).seen;
  const [seeded, setSeeded] = React.useState(false);
  const reseed = React.useRef(false);
  const loading = !seeded || !profilesSeen;
  const judgeConfig = configQuery.data;
  const configUpdatedAt = configQuery.dataUpdatedAt;
  const configFresh = useFreshRead(queryKeys.interceptGetJudgeConfig());

  React.useEffect(() => {
    if (!judgeConfig || !configFresh || !configUpdatedAt || (seeded && !reseed.current)) return;
    reseed.current = false;
    setSeeded(true);
    dispatch({ type: "configLoaded", cfg: judgeConfig });
  }, [seeded, judgeConfig, configFresh, configUpdatedAt]);

  // Approval usage stats: failures must not break the config page; fetched only when enabled.
  const usageQuery = useQuery({
    queryKey: queryKeys.interceptJudgeUsage(30),
    queryFn: () => api.interceptJudgeUsage(30),
    enabled: cfg.enabled,
  });
  const usage = usageQuery.data ?? null;

  const saveRequest = useMutation({
    mutationFn: () => api.interceptSetJudgeConfig(cfg),
    onSuccess: async () => {
      toast.success(t("Model fallback config saved"));
      // read back: if the prompt was cleared, the built-in template is refilled
      reseed.current = true;
      await Promise.all([
        refreshQueries(queryClient, { queryKey: queryKeys.interceptGetJudgeConfig() }),
        refreshQueries(queryClient, { queryKey: queryKeys.llmProfiles() }),
      ]);
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const restoreRequest = useMutation({
    // Clear the prompt and save → the server then returns the full built-in template, refilled into the input.
    mutationFn: async () => {
      await api.interceptSetJudgeConfig({ ...cfg, prompt: "" });
      return api.interceptGetJudgeConfig();
    },
    onSuccess: (j) => {
      void writeQueryData(queryClient, queryKeys.interceptGetJudgeConfig(), j);
      dispatch({ type: "configLoaded", cfg: j });
      toast.success(t("Built-in default template restored"));
    },
    onError: (e) => toast.error(t("Restore failed: {error}", { error: e.message })),
  });
  const saving = saveRequest.isPending || restoreRequest.isPending;

  return (
    <div className="space-y-4">
      {/* Enable switch — standalone highlighted bar */}
      <div
        className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 ${
          cfg.enabled ? "border-violet-400/50 bg-violet-50/40 dark:bg-violet-950/20" : "bg-muted/40"
        }`}
      >
        <div className="flex items-center gap-2.5">
          <BotIcon className={`h-5 w-5 shrink-0 ${cfg.enabled ? "text-violet-600" : "text-muted-foreground"}`} />
          <div>
            <p className="text-sm font-semibold leading-tight">{t("Model fallback approval")}</p>
            <p className="text-xs text-muted-foreground mt-0.5">
              {tRich(
                "Only commands inside the {scope} that {norule} are semantically judged by the model (allow / escalate to human / block)",
                {
                  scope: <span className="font-medium text-foreground">{t("interception scope")}</span>,
                  norule: <span className="font-medium text-foreground">{t("match no interception rule")}</span>,
                },
              )}
            </p>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <span className="text-xs text-muted-foreground">{cfg.enabled ? t("Enabled") : t("Disabled")}</span>
          <Switch
            checked={cfg.enabled}
            aria-label={t("Model fallback approval")}
            disabled={!admin || loading}
            onCheckedChange={(v) => dispatch({ type: "configChanged", patch: { enabled: v } })}
          />
        </div>
      </div>

      {/* Approval token usage stats (global cumulative, independent of per-model configs) */}
      {cfg.enabled && usage && (
        <Card>
          <CardContent className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <div>
                <p className="text-sm font-medium">{t("Approval token consumption")}</p>
                <p className="text-xs text-muted-foreground">
                  {t(
                    "Cumulative model fallback approval usage, metered separately (worker=judge), not mixed with per-model config stats",
                  )}
                </p>
              </div>
              <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => void usageQuery.refetch()}>
                {t("Refresh")}
              </Button>
            </div>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
              <JudgeStat label={t("Approval calls")} value={usage.calls.toLocaleString(intlLocale)} />
              <JudgeStat label={t("Input tokens")} value={formatTokens(usage.input_tokens)} />
              <JudgeStat label={t("Output tokens")} value={formatTokens(usage.output_tokens)} />
              <JudgeStat label={t("Cache read")} value={formatTokens(usage.cache_read_tokens)} />
              <JudgeStat label={t("Cache write")} value={formatTokens(usage.cache_write_tokens)} />
            </div>
            {usage.daily.length > 0 && (
              <div className="mt-4">
                <p className="mb-2 text-[10px] uppercase tracking-wider text-muted-foreground">
                  {t("Daily consumption over the last 30 days (input + output)")}
                </p>
                <JudgeSparkbars daily={usage.daily} />
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {cfg.enabled && (
        <div className="grid gap-4 lg:grid-cols-5">
          {/* Left: prompt editor (expanded inline, main area) */}
          <Card className="lg:col-span-3">
            <CardContent className="flex h-full flex-col gap-2 p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium">{t("Approval prompt")}</p>
                  {admin && (
                    <p className="text-xs text-muted-foreground">
                      {t("The model decides ALLOW / ASK / DENY based on this; directly editable")}
                    </p>
                  )}
                </div>
                {admin && (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-7 text-xs"
                    onClick={() => restoreRequest.mutate()}
                    disabled={saving}
                  >
                    {t("Restore default template")}
                  </Button>
                )}
              </div>
              <Textarea
                className="min-h-[22rem] flex-1 resize-none font-mono text-xs leading-relaxed"
                readOnly={!admin}
                aria-label={t("Approval prompt")}
                value={cfg.prompt}
                onChange={(e) => dispatch({ type: "configChanged", patch: { prompt: e.target.value } })}
                placeholder={t("Leave empty to use the built-in template")}
                spellCheck={false}
              />
              <p className="text-end text-[11px] text-muted-foreground">
                {t("{count} chars", { count: cfg.prompt.length })}
              </p>
            </CardContent>
          </Card>

          {/* Right: decision parameters (settings column) */}
          <Card className="lg:col-span-2">
            <CardContent className="space-y-5 p-4">
              <div className="space-y-4">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                  {t("Judge model and policy")}
                </p>
                {admin && (
                  <Field label={t("Approval model")} htmlFor="judge-approval-model">
                    <Select
                      value={String(cfg.profile_id || 0)}
                      onValueChange={(v) => dispatch({ type: "configChanged", patch: { profile_id: Number(v) } })}
                    >
                      <SelectTrigger id="judge-approval-model">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={FOLLOW_ACTIVE}>{t("Follow active profile")}</SelectItem>
                        {profiles.map((p) => (
                          <SelectItem key={p.id} value={p.id}>
                            {p.name} ({p.model})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </Field>
                )}
                <Field label={t("Judge mode")} htmlFor="judge-mode">
                  <Select
                    disabled={!admin}
                    value={cfg.mode ?? "closed"}
                    onValueChange={(v) =>
                      dispatch({ type: "configChanged", patch: { mode: v as JudgeConfig["mode"] } })
                    }
                  >
                    <SelectTrigger id="judge-mode">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="closed">
                        {t("Closed questions (code decides; prompt is the operator policy; failure asks)")}
                      </SelectItem>
                      <SelectItem value="freeform">{t("Free-form prompt (model decides)")}</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
                <Field label={t("Model judge timeout (seconds)")} htmlFor="judge-timeout">
                  <Input
                    id="judge-timeout"
                    type="number"
                    min={1}
                    readOnly={!admin}
                    value={cfg.timeout_seconds}
                    onChange={(e) => {
                      const n = parseInt(e.target.value, 10);
                      if (n > 0) dispatch({ type: "configChanged", patch: { timeout_seconds: n } });
                    }}
                  />
                </Field>
                <Field label={t("When the model fails (error / timeout / unparsable)")} htmlFor="judge-fail-action">
                  <Select
                    disabled={!admin}
                    value={cfg.fail_action}
                    onValueChange={(v) =>
                      dispatch({ type: "configChanged", patch: { fail_action: v as JudgeConfig["fail_action"] } })
                    }
                  >
                    <SelectTrigger id="judge-fail-action">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="allow">{t("Allow")}</SelectItem>
                      <SelectItem value="ask">{t("Escalate to human approval")}</SelectItem>
                      <SelectItem value="deny">{t("Block")}</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
              </div>

              <Separator />

              <div className="space-y-4">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                  {t('Human approval (when the model decides "ask")')}
                </p>
                <Field label={t("Approval wait timeout (seconds)")} htmlFor="judge-ask-timeout">
                  <Input
                    id="judge-ask-timeout"
                    type="number"
                    min={5}
                    readOnly={!admin}
                    value={cfg.ask_timeout_seconds}
                    onChange={(e) => {
                      const n = parseInt(e.target.value, 10);
                      if (n > 0) dispatch({ type: "configChanged", patch: { ask_timeout_seconds: n } });
                    }}
                  />
                </Field>
                <Field label={t("Default action after timeout")} htmlFor="judge-ask-timeout-action">
                  <Select
                    disabled={!admin}
                    value={cfg.ask_timeout_action}
                    onValueChange={(v) =>
                      dispatch({
                        type: "configChanged",
                        patch: { ask_timeout_action: v as JudgeConfig["ask_timeout_action"] },
                      })
                    }
                  >
                    <SelectTrigger id="judge-ask-timeout-action">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="deny">{t("Block")}</SelectItem>
                      <SelectItem value="allow">{t("Allow")}</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {admin && (
        <div className="flex justify-end">
          <Button size="sm" onClick={() => saveRequest.mutate()} disabled={saving || loading}>
            {saving ? t("Saving…") : t("Save config")}
          </Button>
        </div>
      )}
    </div>
  );
}

// ---- page ----

export default function InterceptPage() {
  const admin = isAdmin(useCurrentUser().role);
  const [tab, setTab] = useQueryState("tab", "rules", ["rules", "judge"]);
  const [state, dispatch] = React.useReducer(interceptPageReducer, initialInterceptPageState);
  const { open, editing, form, regexWarn } = state.editor;

  // ---- tool scope dialog ----
  const { open: scopeOpen, enabledTools } = state.scope;

  // ---- data ----

  const queryClient = useQueryClient();
  const rulesQuery = useQuery({ queryKey: queryKeys.interceptRules(), queryFn: api.interceptRules });
  const rules = rulesQuery.data ?? [];
  const loading = rulesQuery.isPending;
  const rulesRead = useReadState(queryKeys.interceptRules());
  const rulesFresh = rulesRead.fresh;
  // header info bar: tools currently under interception
  const scopeQuery = useQuery({ queryKey: queryKeys.interceptGetToolConfig(), queryFn: api.interceptGetToolConfig });
  const scopeSeen = useReadState(queryKeys.interceptGetToolConfig()).seen;
  const scopeKnown = scopeQuery.data !== undefined;
  const scopeTools = scopeQuery.data?.enabled_tools ?? [];
  const allTools = useQuery({ queryKey: queryKeys.tools(), queryFn: api.tools, enabled: false }).data ?? [];

  const load = () => refreshQueries(queryClient, { queryKey: queryKeys.interceptRules() });

  React.useEffect(() => {
    if (form.match_type !== "regex" || !form.pattern) {
      dispatch({ type: "editorChanged", patch: { regexWarn: false } });
      return;
    }
    try {
      new RegExp(form.pattern);
      dispatch({ type: "editorChanged", patch: { regexWarn: false } });
    } catch {
      // JS RegExp does not support Go RE2 extended syntax (e.g. the (?i) inline flag).
      // This is only a preview validation failure, not proof of invalidity on the Go side; the server does the final check.
      dispatch({ type: "editorChanged", patch: { regexWarn: true } });
    }
  }, [form.pattern, form.match_type]);

  // ---- rule handlers ----

  const draft = React.useRef<RuleForm | null>(null);
  React.useEffect(() => {
    if (open && !editing) draft.current = form;
  }, [open, editing, form]);

  function set(patch: Partial<RuleForm>) {
    if (!editing) draft.current = { ...form, ...patch };
    dispatch({ type: "formFieldChanged", patch });
  }

  const saveRequest = useMutation({
    mutationFn: (rule: InterceptRule | null) =>
      rule ? api.updateInterceptRule(rule.id, form) : api.createInterceptRule(form),
    onSuccess: (_, rule) => {
      toast.success(rule ? t("Rule updated") : t("Rule created"));
      if (!rule) draft.current = null;
      dispatch({ type: "editorChanged", patch: { open: false } });
      void load();
    },
    onError: (e) => toast.error(e.message),
  });
  const saving = saveRequest.isPending;

  function openNew() {
    dispatch({ type: "newRuleOpened" });
    if (draft.current) dispatch({ type: "formFieldChanged", patch: draft.current });
  }

  function handleSave() {
    if (editing && !rulesFresh) return;
    if (!form.name.trim()) {
      toast.error(t("Name cannot be empty"));
      return;
    }
    if (!form.pattern.trim()) {
      toast.error(t("Pattern cannot be empty"));
      return;
    }
    saveRequest.mutate(editing);
  }

  async function handleDelete(id: number) {
    if (!rulesRead.seen) return;
    if (!(await confirmDelete(rules.find((rule) => rule.id === id)?.name ?? ""))) return;
    try {
      await api.deleteInterceptRule(id);
      toast.success(t("Rule deleted"));
      void load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleToggle(rule: InterceptRule) {
    try {
      await api.toggleInterceptRule(rule.id, !rule.enabled);
      void load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  // ---- scope handlers ----

  const scopeLoadRequest = useMutation({
    mutationFn: async () => {
      await Promise.all([
        queryClient.cancelQueries({ queryKey: queryKeys.tools() }),
        queryClient.cancelQueries({ queryKey: queryKeys.interceptGetToolConfig() }),
      ]);
      const [tools, cfg] = await Promise.allSettled([
        queryClient.fetchQuery({ queryKey: queryKeys.tools(), queryFn: api.tools }),
        queryClient.fetchQuery({ queryKey: queryKeys.interceptGetToolConfig(), queryFn: api.interceptGetToolConfig }),
      ]);
      if (cfg.status === "rejected") throw cfg.reason;
      if (tools.status === "rejected") throw tools.reason;
      return cfg.value;
    },
    onSuccess: (cfg) => dispatch({ type: "scopeLoaded", enabledTools: cfg.enabled_tools }),
    onError: (e) => {
      if (isCancelledError(e) || e === queryClient.getQueryState(queryKeys.interceptGetToolConfig())?.error) return;
      toast.error(t("Load failed: {error}", { error: e.message }));
    },
  });
  const scopeLoading = scopeLoadRequest.isPending;

  function openScope() {
    dispatch({ type: "scopeOpenChanged", open: true });
    scopeLoadRequest.mutate();
  }

  const scopeSaveRequest = useMutation({
    mutationFn: (tools: string[]) => api.interceptSetToolConfig(tools),
    onSuccess: (_, tools) => {
      toast.success(t("Interception scope saved"));
      void writeQueryData(queryClient, queryKeys.interceptGetToolConfig(), { enabled_tools: tools });
      dispatch({ type: "scopeOpenChanged", open: false });
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });
  const scopeSaving = scopeSaveRequest.isPending;

  const toolGroups = React.useMemo(() => groupTools(allTools), [allTools]);

  // ---- render ----

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      {/* ---- header ---- */}
      <div className="flex items-center gap-2.5">
        <ShieldAlertIcon className="h-5 w-5 shrink-0" />
        <div>
          <h1 className="text-lg font-semibold leading-tight">{t("Command interception")}</h1>
          <p className="text-sm text-muted-foreground mt-0.5">
            {t(
              "Tools are matched against interception rules before execution; unmatched commands can be judged by the model fallback",
            )}
          </p>
        </div>
      </div>

      {/* ---- interception scope info bar (shared by rule matching and the model fallback: tools outside the scope are handled by neither) ---- */}
      <div
        className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-2.5 sm:flex-nowrap ${
          scopeKnown && scopeTools.length === 0
            ? "border-amber-400/60 bg-amber-50/50 dark:bg-amber-950/20"
            : "bg-muted/40"
        }`}
      >
        <div className="flex min-w-0 items-center gap-2 text-sm">
          <ListFilterIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
          <span className="shrink-0 font-medium">{t("Interception scope")}</span>
          {!scopeKnown ? (
            !scopeSeen && scopeQuery.isError ? (
              <ReadErrorNotice error={scopeQuery.error} onRetry={() => void scopeQuery.refetch()} />
            ) : (
              <span className="text-muted-foreground">{t("Loading…")}</span>
            )
          ) : scopeTools.length === 0 ? (
            <span className="text-amber-700 dark:text-amber-500">
              {t("No tools enabled — neither interception rules nor the model fallback take effect")}
            </span>
          ) : (
            <>
              <Badge variant="secondary" className="shrink-0">
                {t("{count} tools", { count: scopeTools.length })}
              </Badge>
              <span className="truncate text-muted-foreground" title={scopeTools.join(", ")}>
                {scopeTools.join(", ")}
              </span>
            </>
          )}
        </div>
        {admin && (
          <Button
            variant={scopeTools.length === 0 ? "default" : "outline"}
            size="sm"
            className="shrink-0"
            onClick={openScope}
          >
            <ListFilterIcon className="h-4 w-4" />
            {t("Adjust scope")}
          </Button>
        )}
      </div>

      <Tabs value={tab} onValueChange={setTab} className="flex-1">
        <TabsList>
          <TabsTrigger value="rules">{t("Interception rules")}</TabsTrigger>
          <TabsTrigger value="judge">{t("Model config")}</TabsTrigger>
        </TabsList>

        {/* ---- tab: interception rules ---- */}
        <TabsContent value="rules" className="mt-4 flex flex-col gap-4">
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs text-muted-foreground">
              {t("Rules are matched one by one in priority order (higher numbers first); the first match wins")}
            </p>
            {admin && (
              <Button onClick={openNew} size="sm" className="shrink-0">
                <PlusIcon className="h-4 w-4" />
                {t("Create rule")}
              </Button>
            )}
          </div>

          <Card>
            <CardContent className="p-0">
              {!rulesRead.seen && rulesQuery.isError ? (
                <div className="p-6">
                  <ReadErrorNotice error={rulesQuery.error} onRetry={() => void load()} />
                </div>
              ) : loading ? (
                <p className="p-6 text-sm text-muted-foreground">{t("Loading…")}</p>
              ) : rules.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-2 py-16 text-center">
                  <ShieldAlertIcon className="h-8 w-8 text-muted-foreground/40" />
                  <p className="text-sm text-muted-foreground">{t("No rules yet")}</p>
                  {admin && (
                    <Button size="sm" variant="outline" onClick={openNew}>
                      <PlusIcon className="h-4 w-4" />
                      {t("Create the first rule")}
                    </Button>
                  )}
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="w-[72px]">{t("Priority")}</TableHead>
                      <TableHead>{t("Name")}</TableHead>
                      <TableHead className="w-[90px]">{t("Target")}</TableHead>
                      <TableHead className="w-[80px]">{t("Type")}</TableHead>
                      <TableHead>{t("Pattern")}</TableHead>
                      <TableHead className="w-[72px]">{t("Policy")}</TableHead>
                      <TableHead className="w-[64px] text-center">{t("Enabled")}</TableHead>
                      {admin && <TableHead className="w-[80px]" />}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((rule) => (
                      <TableRow key={rule.id} className={!rule.enabled ? "opacity-40" : ""}>
                        <TableCell>
                          <span className="font-mono text-xs tabular-nums">{rule.priority}</span>
                        </TableCell>
                        <TableCell className="font-medium text-sm">{rule.name}</TableCell>
                        <TableCell>
                          <span className="text-xs text-muted-foreground">
                            {rule.match_target === "tool_name" ? t("Tool name") : t("Input content")}
                          </span>
                        </TableCell>
                        <TableCell>
                          <span className="text-xs text-muted-foreground">
                            {rule.match_type === "regex"
                              ? t("Regex")
                              : rule.match_type === "argv"
                                ? t("Argv prefix")
                                : t("String")}
                          </span>
                        </TableCell>
                        <TableCell className="max-w-[220px]">
                          <code className="block truncate rounded bg-muted px-1.5 py-0.5 text-xs font-mono">
                            {rule.match_type === "argv" ? argvLabel(rule.pattern) : rule.pattern}
                          </code>
                        </TableCell>
                        <TableCell>
                          <ActionBadge action={rule.action} />
                        </TableCell>
                        <TableCell className="text-center">
                          <Switch
                            checked={rule.enabled}
                            aria-label={rule.name}
                            disabled={!admin}
                            onCheckedChange={() => handleToggle(rule)}
                          />
                        </TableCell>
                        {admin && (
                          <TableCell>
                            <div className="flex items-center justify-end gap-0.5">
                              <Button
                                size="icon"
                                variant="ghost"
                                className="h-7 w-7"
                                aria-label={t("Edit")}
                                title={t("Edit")}
                                onClick={() => dispatch({ type: "editRuleOpened", rule })}
                                disabled={!rulesFresh}
                              >
                                <PencilIcon className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="icon"
                                variant="ghost"
                                className="h-7 w-7 text-destructive hover:text-destructive"
                                aria-label={t("Delete")}
                                title={t("Delete")}
                                disabled={!rulesRead.seen}
                                onClick={() => handleDelete(rule.id)}
                              >
                                <Trash2Icon className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        )}
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ---- tab: model config ---- */}
        <TabsContent value="judge" className="mt-4">
          <JudgeCard />
        </TabsContent>
      </Tabs>

      {/* ---- editor sheet ---- */}
      <Sheet open={open} onOpenChange={(next) => dispatch({ type: "editorChanged", patch: { open: next } })}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{editing ? t("Edit rule") : t("Create rule")}</SheetTitle>
            <SheetDescription className="text-xs">
              {t("Higher priority matches first; the first matching rule wins and the rest are skipped")}
            </SheetDescription>
          </SheetHeader>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-5 space-y-5">
            <Field label={t("Name")} htmlFor="rule-name">
              <Input
                id="rule-name"
                placeholder={t("Give the rule a name")}
                value={form.name}
                onChange={(e) => set({ name: e.target.value })}
              />
            </Field>

            <Field label={t("Priority (higher numbers match first)")} htmlFor="rule-priority">
              <Input
                id="rule-priority"
                type="number"
                value={form.priority}
                onChange={(e) => set({ priority: parseInt(e.target.value) || 0 })}
              />
            </Field>

            <Separator />

            <Field label={t("Match target")} htmlFor="rule-match-target">
              <Select
                value={form.match_target}
                onValueChange={(v) => set({ match_target: v as RuleForm["match_target"] })}
              >
                <SelectTrigger id="rule-match-target">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="tool_name">{t("Tool name (tool_name)")}</SelectItem>
                  <SelectItem value="tool_input">{t("Input content (tool_input JSON)")}</SelectItem>
                </SelectContent>
              </Select>
            </Field>

            <Field label={t("Match type")} htmlFor="rule-match-type">
              <Select
                value={form.match_type}
                onValueChange={(v) => {
                  const match_type = v as RuleForm["match_type"];
                  // An argv rule always matches the Bash command in tool_input.
                  set(match_type === "argv" ? { match_type, match_target: "tool_input" } : { match_type });
                }}
              >
                <SelectTrigger id="rule-match-type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="string">{t("String contains")}</SelectItem>
                  <SelectItem value="regex">{t("Regular expression")}</SelectItem>
                  <SelectItem value="argv">{t("Argv prefix (Bash only)")}</SelectItem>
                </SelectContent>
              </Select>
            </Field>

            <Field label={t("Pattern")} htmlFor="rule-pattern">
              <Input
                id="rule-pattern"
                placeholder={
                  form.match_type === "regex" ? "^Bash$" : form.match_type === "argv" ? '["git","push"]' : "rm -rf"
                }
                value={form.pattern}
                onChange={(e) => set({ pattern: e.target.value })}
              />
              {regexWarn && (
                <p className="text-xs text-amber-600 mt-1">
                  {tRich(
                    "Contains Go RE2 extended syntax (e.g. {example}); the browser cannot preview it, and the server validates on submission",
                    {
                      example: <code className="font-mono">(?i)</code>,
                    },
                  )}
                </p>
              )}
              {form.match_type === "argv" && (
                <p className="text-xs text-amber-600 mt-1">
                  {t("JSON array of 1 to 8 tokens: the program and its subcommands, no flags.")}{" "}
                  {tRich("Matches a single simple Bash command whose prefix is exactly {prefix}.", {
                    prefix: <code className="font-mono">{argvLabel(form.pattern)}</code>,
                  })}{" "}
                  {tRich("Flags are not constrained: {pattern} also covers {command}.", {
                    pattern: <code className="font-mono">[&quot;git&quot;,&quot;push&quot;]</code>,
                    command: <code className="font-mono">git push --force</code>,
                  })}
                </p>
              )}
            </Field>

            <Separator />

            <Field label={t("Interception policy")} htmlFor="rule-policy">
              <Select value={form.action} onValueChange={(v) => set({ action: v as InterceptAction })}>
                <SelectTrigger id="rule-policy" className="max-w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="allow">
                    {t("Allow — pass through directly, skipping the remaining rules")}
                  </SelectItem>
                  <SelectItem value="deny">
                    {t("Block — cut it off and return a denial message to the model")}
                  </SelectItem>
                  <SelectItem value="ask">{t("Ask the user — wait for approval")}</SelectItem>
                </SelectContent>
              </Select>
            </Field>

            {form.action !== "allow" && (
              <Field
                label={
                  form.action === "deny" ? t("Denial message (returned to the model)") : t("Approval note (optional)")
                }
                htmlFor="rule-message"
              >
                <Textarea
                  id="rule-message"
                  placeholder={form.action === "deny" ? t("Blocked by the security policy") : ""}
                  value={form.message}
                  onChange={(e) => set({ message: e.target.value })}
                  rows={2}
                  className="resize-none"
                />
              </Field>
            )}

            {form.action === "ask" && (
              <>
                <Separator />
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium">{t("Enable approval timeout")}</p>
                    <p className="text-xs text-muted-foreground">
                      {t("Handle automatically after the timeout instead of waiting")}
                    </p>
                  </div>
                  <Switch
                    checked={form.timeout_enabled}
                    aria-label={t("Enable approval timeout")}
                    onCheckedChange={(v) => set({ timeout_enabled: v })}
                  />
                </div>
                {form.timeout_enabled && (
                  <div className="flex items-end gap-3">
                    <Field label={t("Timeout (seconds)")} htmlFor="rule-timeout-seconds">
                      <Input
                        id="rule-timeout-seconds"
                        type="number"
                        min={5}
                        className="w-28"
                        value={form.timeout_seconds}
                        onChange={(e) => {
                          const n = parseInt(e.target.value, 10);
                          if (n > 0) set({ timeout_seconds: n });
                        }}
                      />
                    </Field>
                    <Field label={t("Timeout action")} htmlFor="rule-timeout-action">
                      <Select
                        value={form.timeout_action}
                        onValueChange={(v) => set({ timeout_action: v as "deny" | "allow" })}
                      >
                        <SelectTrigger id="rule-timeout-action" className="w-32">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="deny">{t("Auto-deny")}</SelectItem>
                          <SelectItem value="allow">{t("Auto-allow")}</SelectItem>
                        </SelectContent>
                      </Select>
                    </Field>
                  </div>
                )}
              </>
            )}

            <Separator />

            <div className="flex items-center gap-3">
              <Switch id="rule-enabled" checked={form.enabled} onCheckedChange={(v) => set({ enabled: v })} />
              <Label htmlFor="rule-enabled" className="cursor-pointer">
                {t("Enable this rule")}
              </Label>
            </div>
          </div>

          <SheetFooter className="border-t px-6 py-4 flex-row justify-end gap-2">
            <Button
              variant="outline"
              onClick={() => {
                if (!editing) draft.current = null;
                dispatch({ type: "editorChanged", patch: { open: false } });
              }}
            >
              {t("Cancel")}
            </Button>
            <Button onClick={handleSave} disabled={saving || (editing !== null && !rulesFresh)}>
              {saving ? t("Saving…") : t("Save")}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      {/* ---- scope dialog ---- */}
      <Dialog open={scopeOpen} onOpenChange={(next) => dispatch({ type: "scopeOpenChanged", open: next })}>
        <DialogContent
          className="sm:max-w-lg flex flex-col overflow-hidden p-0 gap-0"
          style={{ maxHeight: "min(80vh, 560px)" }}
        >
          <DialogHeader className="shrink-0 border-b px-6 py-4">
            <DialogTitle className="flex items-center gap-2">
              <ListFilterIcon className="h-4 w-4" />
              {t("Interception scope")}
            </DialogTitle>
            <DialogDescription className="text-xs">
              {t(
                "Only tools with interception enabled go through rule matching; all other tools pass through directly",
              )}
            </DialogDescription>
          </DialogHeader>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-4 space-y-5">
            {scopeLoading ? (
              <p className="text-sm text-muted-foreground py-4">{t("Loading…")}</p>
            ) : (
              toolGroups.map((group, gi) => (
                <div key={group.label}>
                  {gi > 0 && <Separator className="mb-5" />}
                  <p className="text-[10px] font-semibold text-muted-foreground uppercase tracking-wider mb-2">
                    {group.label}
                  </p>
                  <div className="space-y-0.5">
                    {group.tools.map((tool) => (
                      <div key={tool.key} className="flex items-center gap-3 rounded-md px-2 py-1.5 hover:bg-muted/50">
                        <Switch
                          id={`scope-${tool.key}`}
                          checked={enabledTools.has(tool.key) || gatedWithBash(tool.key, enabledTools)}
                          disabled={gatedWithBash(tool.key, enabledTools)}
                          onCheckedChange={(v) => dispatch({ type: "scopeToolChecked", key: tool.key, checked: v })}
                        />
                        <label htmlFor={`scope-${tool.key}`} className="flex-1 min-w-0 cursor-pointer">
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-sm">{tool.key}</span>
                            {tool.kind && tool.kind !== "builtin" && (
                              <Badge variant="outline" className="px-1 py-0 text-[10px]">
                                {tool.kind}
                              </Badge>
                            )}
                          </div>
                          {tool.description && (
                            <p className="text-[11px] text-muted-foreground line-clamp-1">{tool.description}</p>
                          )}
                        </label>
                      </div>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="shrink-0 border-t px-6 py-3 flex justify-end gap-2">
            <Button variant="outline" size="sm" onClick={() => dispatch({ type: "scopeOpenChanged", open: false })}>
              {t("Cancel")}
            </Button>
            <Button
              size="sm"
              onClick={() => scopeLoadRequest.isSuccess && scopeSaveRequest.mutate([...enabledTools])}
              disabled={scopeSaving || scopeLoading || !scopeLoadRequest.isSuccess}
            >
              {scopeSaving ? t("Saving…") : t("Save")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
