"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlayIcon, PlusIcon, RotateCcwIcon, SaveIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useCurrentUser } from "@/hooks/use-current-user";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import { isAdmin } from "@/lib/roles";
import type { Agent, Tool } from "@/lib/types";

import {
  type CustomToolForm,
  type CustomToolKind,
  customToolDialogReducer,
  initialCustomToolDialogState,
} from "./_state/custom-tool-dialog.reducer";
import { createToolEditorState, type ParamRow, toolEditorReducer } from "./_state/tool-editor.reducer";
import { initialToolsPageState, toolsPageReducer } from "./_state/tools-page.reducer";

// Traffic tools are host tools gated by the global traffic capture switch: bindable, but
// only usable when capture is on. Keep in sync with traffic.SeedToolMetas.
const TRAFFIC_TOOL_KEYS = new Set(["traffic_search", "traffic_get"]);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function toRows(schema: Record<string, any>): ParamRow[] {
  const props = (schema?.properties ?? {}) as Record<string, Record<string, unknown>>;
  const required = new Set<string>((schema?.required as string[]) ?? []);
  const rows: ParamRow[] = [];
  for (const [name, p] of Object.entries(props)) {
    const type = String(p?.type ?? "");
    const hasDefault = p != null && "default" in p && (p as Record<string, unknown>).default != null;
    rows.push({
      name,
      type,
      required: required.has(name),
      description: String(p?.description ?? ""),
      defaultStr: hasDefault ? String((p as Record<string, unknown>).default) : "",
      scalar: ["string", "integer", "number", "boolean"].includes(type),
    });
    // Expand items.properties for array params so sub-fields are editable.
    if (type === "array") {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const itemProps = (p as any)?.items?.properties as Record<string, Record<string, unknown>> | undefined;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const itemRequired = new Set<string>(((p as any)?.items?.required as string[]) ?? []);
      if (itemProps) {
        for (const [subName, subP] of Object.entries(itemProps)) {
          const subType = String((subP as Record<string, unknown>)?.type ?? "");
          const subHasDefault = subP != null && "default" in subP && subP.default != null;
          rows.push({
            name: subName,
            type: subType,
            required: itemRequired.has(subName),
            description: String(subP?.description ?? ""),
            defaultStr: subHasDefault ? String(subP.default) : "",
            scalar: ["string", "integer", "number", "boolean"].includes(subType),
            parentKey: name,
          });
        }
      }
    }
  }
  return rows;
}

// coerceDefault turns the edited default string back into a typed JSON value, or
// undefined to drop the "default" key entirely.
function coerceDefault(type: string, raw: string): unknown {
  const s = raw.trim();
  if (s === "") return undefined;
  if (type === "integer" || type === "number") {
    const n = Number(s);
    return Number.isNaN(n) ? undefined : n;
  }
  if (type === "boolean") return s === "true";
  return raw;
}

// applyRows writes edited rows back into a deep-copied schema (structure untouched).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function applyRows(schema: Record<string, any>, rows: ParamRow[]): Record<string, any> {
  const next = structuredClone(schema ?? {});
  const props = (next.properties ?? {}) as Record<string, Record<string, unknown>>;
  for (const r of rows) {
    if (r.parentKey) {
      // Sub-field of an array param's items.properties
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const parent = props[r.parentKey] as any;
      const subP = parent?.items?.properties?.[r.name] as Record<string, unknown> | undefined;
      if (!subP) continue;
      subP.description = r.description;
      if (r.scalar) {
        const dv = coerceDefault(r.type, r.defaultStr);
        if (dv === undefined) delete subP.default;
        else subP.default = dv;
      }
    } else {
      const p = props[r.name];
      if (!p) continue;
      p.description = r.description;
      if (r.scalar) {
        const dv = coerceDefault(r.type, r.defaultStr);
        if (dv === undefined) delete p.default;
        else p.default = dv;
      }
    }
  }
  return next;
}

// ToolEditor is the full edit form for one tool, rendered inside the drawer.
// Members read it.
function ToolEditor({
  tool,
  agents,
  captureOn,
  ready,
  readErrors,
  onSaved,
  onClose,
}: {
  tool: Tool;
  agents: Agent[];
  captureOn: boolean;
  ready: boolean;
  readErrors: React.ReactNode;
  onSaved: () => void;
  onClose: () => void;
}) {
  const admin = isAdmin(useCurrentUser().role);
  // traffic tools can't be bound/enabled until the global traffic capture switch is on.
  const trafficGated = admin && TRAFFIC_TOOL_KEYS.has(tool.key) && !captureOn;
  const [state, dispatch] = React.useReducer(toolEditorReducer, tool, (initial) =>
    createToolEditorState(initial, toRows(initial.schema)),
  );
  const { description, bound, enabled, rows } = state.form;
  React.useEffect(() => {
    dispatch({ type: "toolLoaded", tool, rows: toRows(tool.schema) });
  }, [tool]);

  const save = useMutation({
    mutationFn: () =>
      api.saveTool(tool.key, {
        description,
        schema: applyRows(tool.schema, rows),
        agents: bound,
        enabled,
      }),
    onSuccess: () => {
      toast.success(t('Tool "{key}" saved', { key: tool.key }));
      onSaved();
      onClose();
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });
  async function reset() {
    try {
      await api.resetTool(tool.key);
      toast.success(t('Restored "{key}" to the code default', { key: tool.key }));
      onSaved();
      onClose();
    } catch (e) {
      toast.error(t("Restore failed: {error}", { error: (e as Error).message }));
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4">
        {readErrors}
        {trafficGated && (
          <div className="border-amber-500/40 bg-amber-500/10 text-muted-foreground rounded-md border px-3 py-2 text-xs">
            {(() => {
              const [before, after] = t("This tool depends on {capture}.").split("{capture}");
              return (
                <>
                  {before}
                  <b>{t("traffic capture")}</b>
                  {after}
                </>
              );
            })()} {t(
              'Enable traffic capture under "System settings" first before binding it to agents and enabling it.',
            )}
          </div>
        )}
        {/* binding + switch */}
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
          <div className="grid gap-1.5">
            <Label className="text-muted-foreground text-xs">
              {t("Bind agents (controls which agents get this tool)")}
            </Label>
            <div className="flex flex-wrap gap-3">
              {agents.map((ag) => (
                <div key={ag.key} className="flex items-center gap-2 text-sm">
                  <Checkbox
                    aria-label={ag.name}
                    checked={bound.includes(ag.key)}
                    disabled={!admin || trafficGated}
                    onCheckedChange={() => dispatch({ type: "agentToggled", agent: ag.key })}
                  />
                  {ag.name}
                  <span className="text-muted-foreground font-mono text-xs">{ag.key}</span>
                </div>
              ))}
              {agents.length === 0 && <span className="text-muted-foreground text-xs">{t("(no agents)")}</span>}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Switch
              checked={enabled}
              disabled={!admin}
              onCheckedChange={(v) => dispatch({ type: "formFieldChanged", patch: { enabled: v } })}
              id={`en-${tool.key}`}
            />
            <Label htmlFor={`en-${tool.key}`} className="text-sm">
              {t("Enable")}
            </Label>
          </div>
        </div>

        {/* description */}
        <div className="grid gap-1.5">
          <Label className="text-muted-foreground text-xs">{t("Tool description (sent to the model)")}</Label>
          <Textarea
            className="font-mono text-xs"
            rows={6}
            readOnly={!admin}
            value={description}
            onChange={(e) => dispatch({ type: "formFieldChanged", patch: { description: e.target.value } })}
          />
        </div>

        {/* params */}
        <div className="grid gap-2">
          <Label className="text-muted-foreground text-xs">
            {admin
              ? t("Parameters (name / type / required are read-only; description and default are editable)")
              : t("Params")}
          </Label>
          {rows.length === 0 && <span className="text-muted-foreground text-xs">{t("(no parameters)")}</span>}
          {rows.map((r, i) => (
            <div
              key={(r.parentKey ?? "") + "." + r.name}
              className={
                r.parentKey ? "border-l-2 border-muted ml-3 pl-3 grid gap-2 py-2" : "grid gap-2 rounded-md border p-3"
              }
            >
              <div className="flex flex-wrap items-center gap-2">
                {r.parentKey && <span className="text-muted-foreground font-mono text-[10px]">↳</span>}
                <span className="font-mono text-sm">{r.name}</span>
                <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                  {r.type || "?"}
                </Badge>
                {r.required && (
                  <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                    {t("Required")}
                  </Badge>
                )}
                {r.parentKey && <span className="text-muted-foreground text-[10px]">{t("items sub-field")}</span>}
              </div>
              <div className="grid gap-2">
                <div className="grid gap-1">
                  <Label className="text-muted-foreground text-[11px]">{t("Description")}</Label>
                  <Input
                    className="text-xs"
                    readOnly={!admin}
                    value={r.description}
                    onChange={(e) => dispatch({ type: "rowChanged", index: i, patch: { description: e.target.value } })}
                  />
                </div>
                <div className="grid gap-1">
                  <Label className="text-muted-foreground text-[11px]">{t("Default")}</Label>
                  <Input
                    className="text-xs"
                    placeholder={r.scalar ? t("(empty = no default)") : t("scalars only")}
                    disabled={!r.scalar}
                    readOnly={!admin}
                    value={r.defaultStr}
                    onChange={(e) => dispatch({ type: "rowChanged", index: i, patch: { defaultStr: e.target.value } })}
                  />
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {admin && (
        <>
          <Separator className="mt-4" />
          <div className="flex flex-wrap gap-2 p-4">
            <Button size="sm" onClick={() => ready && save.mutate()} disabled={save.isPending || !ready}>
              <SaveIcon /> {t("Save")}
            </Button>
            <Button size="sm" variant="outline" onClick={reset}>
              <RotateCcwIcon /> {t("Restore defaults")}
            </Button>
          </div>
        </>
      )}
    </div>
  );
}

// ToolGridCard is one clickable tile in the catalog grid.
function ToolGridCard({ tool, onClick }: { tool: Tool; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="hover:border-primary/50 hover:bg-muted/40 focus-visible:ring-ring flex flex-col gap-2 rounded-lg border p-4 text-left transition-colors focus-visible:ring-2 focus-visible:outline-none"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-sm font-medium">{tool.key}</span>
        {tool.system ? (
          <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
            {t("System")}
          </Badge>
        ) : (
          <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
            {t("Custom · {kind}", { kind: tool.kind ?? "" })}
          </Badge>
        )}
        {tool.deferred && (
          <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
            {t("deferred")}
          </Badge>
        )}
        {!tool.enabled && (
          <Badge variant="outline" className="text-destructive px-1.5 py-0 text-[10px]">
            {t("Disabled")}
          </Badge>
        )}
        <Badge
          variant="secondary"
          className="ml-auto px-1.5 py-0 text-[10px] tabular-nums"
          title={t("{count} calls in total", { count: tool.calls ?? 0 })}
        >
          {t("{count} calls", { count: tool.calls ?? 0 })}
        </Badge>
      </div>
      <p className="text-muted-foreground line-clamp-1 h-4 text-xs">{tool.description || t("(no description)")}</p>
      <div className="mt-auto flex flex-wrap gap-1 pt-1">
        {tool.agents.length === 0 && (
          <span className="text-muted-foreground text-[10px]">{t("(no agents bound)")}</span>
        )}
        {tool.agents.map((a) => (
          <Badge key={a} variant="outline" className="px-1.5 py-0 text-[10px]">
            {a}
          </Badge>
        ))}
      </div>
    </button>
  );
}

export default function ToolsPage() {
  const admin = isAdmin(useCurrentUser().role);
  const [tab, setTab] = useQueryState("tab", "system", ["system", "custom"]);
  const [state, dispatch] = React.useReducer(toolsPageReducer, initialToolsPageState);
  const { query } = state;
  const { selectedKey, customEdit } = state.editing;

  const queryClient = useQueryClient();
  const toolsQuery = useQuery({ queryKey: queryKeys.tools(), queryFn: api.tools });
  const tools = toolsQuery.data ?? [];
  const toolsRead = useReadState(queryKeys.tools(), { silent: true });
  const toolsFresh = toolsRead.fresh;
  const agentsQuery = useQuery({ queryKey: queryKeys.agents(), queryFn: api.agents });
  const agents = agentsQuery.data ?? [];
  const captureQuery = useQuery({
    queryKey: queryKeys.settings(),
    queryFn: api.settings,
    select: (s) => !!s.traffic_capture,
    enabled: admin,
  });
  const captureOn = captureQuery.data ?? false;
  const editorReadErrors = [toolsQuery, agentsQuery, captureQuery].map(
    (q, i) => q.isError && <ReadErrorNotice key={i} error={q.error} onRetry={() => void q.refetch()} />,
  );
  const reload = () => void refreshQueries(queryClient, { queryKey: queryKeys.tools() });

  const selected = tools.find((t) => t.key === selectedKey) ?? null;
  const matchTool = React.useCallback(
    (t: Tool) => {
      const q = query.trim().toLowerCase();
      if (!q) return true;
      return (
        t.key.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.agents.some((a) => a.toLowerCase().includes(q))
      );
    },
    [query],
  );
  const systemTools = tools.filter((t) => t.system && matchTool(t));
  const customTools = tools.filter((t) => !t.system && matchTool(t));
  const allSystemCount = tools.filter((t) => t.system).length;
  const allCustomCount = tools.filter((t) => !t.system).length;
  // For members, who do not read that a click on a card edits the tool.
  const countOf = (shown: number, total: number) =>
    query.trim() ? `${shown} / ${total}` : t("{total} total", { total });
  const toolsPending =
    toolsQuery.data === undefined &&
    (toolsQuery.isError ? (
      <React.Fragment />
    ) : (
      <p className="text-muted-foreground py-6 text-center text-sm">{t("Loading…")}</p>
    ));

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("Tools")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("Descriptions/bindings for system tools, plus custom tools (command/script/http)")}
          </p>
        </div>
        <div className="relative w-64">
          <SearchIcon className="text-muted-foreground absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2" />
          <Input
            className="h-8 pl-8 text-sm"
            placeholder={t("Search tool name, description, agent…")}
            value={query}
            onChange={(e) => dispatch({ type: "queryChanged", query: e.target.value })}
          />
        </div>
      </div>

      {toolsQuery.isError && <ReadErrorNotice error={toolsQuery.error} onRetry={() => void toolsQuery.refetch()} />}

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="system">{t("System tools")}</TabsTrigger>
          <TabsTrigger value="custom">{t("Custom tools")}</TabsTrigger>
        </TabsList>

        <TabsContent value="system">
          <Card>
            <CardHeader>
              <CardTitle>{t("System tools")}</CardTitle>
              <CardDescription>
                {toolsQuery.data !== undefined &&
                  (!admin
                    ? countOf(systemTools.length, allSystemCount)
                    : query.trim()
                      ? t(
                          "{count} / {total} matching; click a card to edit the description, parameter defaults and agent bindings",
                          { count: systemTools.length, total: allSystemCount },
                        )
                      : t(
                          "{total} total; click a card to edit the description, parameter defaults and agent bindings",
                          {
                            total: allSystemCount,
                          },
                        ))}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {toolsPending ||
                (systemTools.length === 0 ? (
                  <p className="text-muted-foreground py-6 text-center text-sm">
                    {query.trim()
                      ? t("No matching system tools")
                      : t("(no system tools yet, waiting for the backend seed)")}
                  </p>
                ) : (
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {systemTools.map((t) => (
                      <ToolGridCard
                        key={t.key}
                        tool={t}
                        onClick={() => toolsFresh && dispatch({ type: "toolOpened", tool: t })}
                      />
                    ))}
                  </div>
                ))}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="custom">
          <Card>
            <CardHeader>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <CardTitle>{t("Custom tools")}</CardTitle>
                  <CardDescription>
                    {toolsQuery.data !== undefined &&
                      (!admin
                        ? countOf(customTools.length, allCustomCount)
                        : query.trim()
                          ? t("shell/command/script/http, {count} / {total} matching; click a card to edit", {
                              count: customTools.length,
                              total: allCustomCount,
                            })
                          : t(
                              "shell (bash declaration) / command (command template) / script (Python) / http (API), {total} total; click a card to edit",
                              { total: allCustomCount },
                            ))}
                  </CardDescription>
                </div>
                {admin && (
                  <Button size="sm" onClick={() => dispatch({ type: "customToolCreateStarted" })}>
                    <PlusIcon /> {t("Create custom tool")}
                  </Button>
                )}
              </div>
            </CardHeader>
            <CardContent>
              {toolsPending ||
                (customTools.length === 0 ? (
                  <p className="text-muted-foreground py-6 text-center text-sm">
                    {query.trim()
                      ? t("No matching custom tools")
                      : admin
                        ? t("(no custom tools yet; click 'Create custom tool' in the top right)")
                        : t("(no tools)")}
                  </p>
                ) : (
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {customTools.map((t) => (
                      <ToolGridCard
                        key={t.key}
                        tool={t}
                        onClick={() => toolsFresh && dispatch({ type: "toolOpened", tool: t })}
                      />
                    ))}
                  </div>
                ))}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Sheet open={!!selected} onOpenChange={(o) => !o && dispatch({ type: "toolEditorClosed" })}>
        <SheetContent side="right" className="gap-0 p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-lg">
          {selected && (
            <>
              <SheetHeader className="px-4">
                <SheetTitle className="font-mono">{selected.key}</SheetTitle>
                <SheetDescription>
                  {admin ? t("Edit the description, parameter defaults and agent bindings") : t("System tools")}
                </SheetDescription>
              </SheetHeader>
              <ToolEditor
                key={selected.key}
                tool={selected}
                agents={agents}
                captureOn={captureOn}
                ready={toolsFresh}
                readErrors={editorReadErrors}
                onSaved={reload}
                onClose={() => dispatch({ type: "toolEditorClosed" })}
              />
            </>
          )}
        </SheetContent>
      </Sheet>

      <CustomToolDialog
        edit={customEdit}
        latest={tools.find((x) => customEdit !== "new" && x.key === customEdit?.key)}
        agents={agents}
        ready={toolsFresh}
        readErrors={editorReadErrors}
        canDelete={toolsRead.seen}
        onClose={() => dispatch({ type: "customEditorClosed" })}
        onSaved={() => {
          dispatch({ type: "customEditorClosed" });
          reload();
        }}
      />
    </div>
  );
}

// ---- custom tool editor ----

// Members read the tool: the server hides the keys in it.
function CustomToolDialog({
  edit,
  latest,
  agents,
  ready,
  readErrors,
  canDelete,
  onClose,
  onSaved,
}: {
  edit: Tool | "new" | null;
  latest: Tool | undefined;
  agents: Agent[];
  ready: boolean;
  readErrors: React.ReactNode;
  canDelete: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const admin = isAdmin(useCurrentUser().role);
  const isNew = edit === "new";
  const tool = edit && edit !== "new" ? edit : null;
  const [state, dispatch] = React.useReducer(customToolDialogReducer, initialCustomToolDialogState);
  const { key, description, kind, ex, schemaText, bound, deferred, enabled } = state.form;
  const draft = React.useRef<CustomToolForm | null>(null);
  const { paramsText, result: testResult } = state.test;

  // (re)load form state when opening.
  React.useEffect(() => {
    if (!edit) return;
    dispatch({ type: "editLoaded", edit });
    if (edit === "new" && draft.current) {
      const { ex, ...patch } = draft.current;
      dispatch({ type: "formFieldChanged", patch });
      dispatch({ type: "execFieldChanged", patch: ex });
    }
  }, [edit]);
  React.useEffect(() => {
    if (latest) dispatch({ type: "toolRefreshed", tool: latest });
  }, [latest]);

  function buildExec(): Record<string, unknown> {
    if (kind === "shell") return {};
    const t = ex.timeout_ms ? Number(ex.timeout_ms) : undefined;
    if (kind === "command") return { command: ex.command, timeout_ms: t };
    if (kind === "script") return { code: ex.code, timeout_ms: t };
    let headers: Record<string, string> = {};
    if (ex.headers.trim()) {
      try {
        headers = JSON.parse(ex.headers);
      } catch {
        /* validated on save */
      }
    }
    return {
      method: ex.method,
      url: ex.url,
      headers,
      body: ex.body,
      timeout_ms: t,
      proxy: ex.proxy,
      use_recording_proxy: ex.use_recording_proxy,
    };
  }

  const saveMutation = useMutation({
    mutationFn: async (v: { isNew: boolean; key: string; payload: Parameters<typeof api.updateCustomTool>[1] }) => {
      if (v.isNew) await api.createCustomTool({ key: v.key, ...v.payload });
      else await api.updateCustomTool(v.key, v.payload);
    },
    onSuccess: (_, v) => {
      if (v.isNew) draft.current = null;
      toast.success(v.isNew ? t("Custom tool created") : t("Saved"));
      onSaved();
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
    gcTime: 0,
    onSettled: () => {
      saveMutation.reset();
    },
  });

  function save() {
    if (!isNew && !ready) return;
    if (isNew && !/^[a-z][a-z0-9_]*$/.test(key.trim())) {
      toast.error(t("key must start with a lowercase letter and contain only lowercase letters/digits/underscores"));
      return;
    }
    let schema: Record<string, unknown> = {};
    if (schemaText.trim()) {
      try {
        schema = JSON.parse(schemaText);
      } catch {
        toast.error(t("Invalid parameter JSON Schema"));
        return;
      }
    }
    if (kind === "http" && ex.headers.trim()) {
      try {
        JSON.parse(ex.headers);
      } catch {
        toast.error(t("Invalid headers JSON"));
        return;
      }
    }
    if (kind === "http") {
      const props = (schema as { properties?: Record<string, unknown> }).properties;
      if (!props || Object.keys(props).length === 0) {
        toast.error(t("http tools must provide a parameter JSON Schema (with properties; cannot be empty)"));
        return;
      }
    }
    const payload = {
      description,
      schema: kind === "shell" ? {} : schema,
      agents: bound,
      enabled,
      kind,
      exec: buildExec(),
      deferred: kind === "shell" ? false : deferred,
    };
    saveMutation.mutate({ isNew, key: isNew ? key.trim() : tool!.key, payload });
  }
  async function del() {
    if (!tool || !canDelete) return;
    try {
      await api.deleteCustomTool(tool.key);
      toast.success(t("Deleted"));
      onSaved();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  }
  const testMutation = useMutation({
    mutationFn: api.testCustomTool,
    onSuccess: (r) => dispatch({ type: "testChanged", patch: { result: r } }),
    onError: (e) => dispatch({ type: "testChanged", patch: { result: { output: e.message, is_error: true } } }),
    gcTime: 0,
    onSettled: () => {
      testMutation.reset();
    },
  });
  // runTest dry-runs the CURRENT form (unsaved) with the sample params, so a
  // template/script/request can be debugged before saving.
  function runTest() {
    let params: Record<string, unknown> = {};
    if (paramsText.trim()) {
      try {
        params = JSON.parse(paramsText);
      } catch {
        toast.error(t("Invalid test parameter JSON"));
        return;
      }
    }
    if (kind === "http" && ex.headers.trim()) {
      try {
        JSON.parse(ex.headers);
      } catch {
        toast.error(t("Invalid headers JSON"));
        return;
      }
    }
    dispatch({ type: "testChanged", patch: { result: null } });
    // key: a saved tool's stored secrets replace the masked placeholders.
    testMutation.mutate({ key: tool?.key, kind, exec: buildExec(), params });
  }

  return (
    <Sheet
      open={!!edit}
      onOpenChange={(next) => {
        if (next) return;
        if (isNew) draft.current = state.form;
        onClose();
      }}
    >
      <SheetContent
        side="right"
        className="flex flex-col gap-0 p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-2xl"
      >
        <SheetHeader className="px-4">
          <SheetTitle>
            {isNew ? t("Create custom tool") : admin ? t("Edit {key}", { key: tool?.key ?? "" }) : tool?.key}
          </SheetTitle>
          <SheetDescription>
            {t(
              "shell = a bash environment declaration (name + description only, telling the model bash is available); command/script/http need an execution spec.",
            )}
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4">
          {readErrors}
          <div className="grid gap-1.5">
            <Label className="text-xs">{t("Key")}</Label>
            <Input
              className="font-mono"
              placeholder={t("e.g. nmap_scan")}
              value={key}
              disabled={!isNew}
              onChange={(e) => dispatch({ type: "formFieldChanged", patch: { key: e.target.value } })}
            />
          </div>
          <div className="grid gap-1.5">
            <Label className="text-xs">{t("Description (sent to the model)")}</Label>
            <Textarea
              rows={2}
              readOnly={!admin}
              value={description}
              onChange={(e) => dispatch({ type: "formFieldChanged", patch: { description: e.target.value } })}
            />
          </div>

          <div className="grid gap-1.5">
            <Label className="text-xs">{t("Type")}</Label>
            <Select
              disabled={!admin}
              value={kind}
              onValueChange={(v) => dispatch({ type: "formFieldChanged", patch: { kind: v as CustomToolKind } })}
            >
              <SelectTrigger className="w-56">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="shell">{t("shell (bash environment declaration)")}</SelectItem>
                <SelectItem value="command">{t("command (shell command template)")}</SelectItem>
                <SelectItem value="script">{t("script (Python script)")}</SelectItem>
                <SelectItem value="http">{t("http (API request)")}</SelectItem>
              </SelectContent>
            </Select>
            {kind === "shell" && (
              <p className="text-muted-foreground text-xs">
                {t(
                  'Suited to well-known tools like nmap, sqlmap, ffuf — the model already knows their usage; you only need to declare "can be invoked in bash". The name + description are appended to the Bash tool\'s description.',
                )}
              </p>
            )}
          </div>

          {kind === "command" && (
            <div className="grid gap-1.5">
              <Label className="text-xs">
                {t("Command template (placeholder {param}, e.g. nmap -p {ports} {target})")}
              </Label>
              <Textarea
                className="font-mono text-xs"
                rows={2}
                readOnly={!admin}
                value={ex.command}
                onChange={(e) => dispatch({ type: "execFieldChanged", patch: { command: e.target.value } })}
              />
            </div>
          )}
          {kind === "script" && (
            <div className="grid gap-1.5">
              <Label className="text-xs">
                {t('Python body (params arrive via stdin JSON / os.environ["TOOL_X"])')}
              </Label>
              <Textarea
                className="font-mono text-xs"
                rows={10}
                readOnly={!admin}
                value={ex.code}
                placeholder={"import json,sys\nargs=json.load(sys.stdin)\nprint(...)"}
                onChange={(e) => dispatch({ type: "execFieldChanged", patch: { code: e.target.value } })}
              />
            </div>
          )}
          {kind === "http" && (
            <div className="grid gap-2">
              <div className="flex gap-2">
                <div className="grid gap-1.5">
                  <Label className="text-xs">{t("Method")}</Label>
                  <Input
                    className="w-24"
                    readOnly={!admin}
                    value={ex.method}
                    onChange={(e) => dispatch({ type: "execFieldChanged", patch: { method: e.target.value } })}
                  />
                </div>
                <div className="grid flex-1 gap-1.5">
                  <Label className="text-xs">{t("URL (may contain {param})")}</Label>
                  <Input
                    className="font-mono text-xs"
                    readOnly={!admin}
                    value={ex.url}
                    onChange={(e) => dispatch({ type: "execFieldChanged", patch: { url: e.target.value } })}
                  />
                </div>
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">{t("Headers (JSON, may contain {param})")}</Label>
                <Textarea
                  className="font-mono text-xs"
                  rows={2}
                  readOnly={!admin}
                  value={ex.headers}
                  placeholder={'{"Authorization": "Bearer {token}"}'}
                  onChange={(e) => dispatch({ type: "execFieldChanged", patch: { headers: e.target.value } })}
                />
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">{t("Body (may contain {param})")}</Label>
                <Textarea
                  className="font-mono text-xs"
                  rows={2}
                  readOnly={!admin}
                  value={ex.body}
                  onChange={(e) => dispatch({ type: "execFieldChanged", patch: { body: e.target.value } })}
                />
              </div>
              <div className="flex items-center gap-4">
                <div className="grid gap-1.5">
                  <Label className="text-xs">{t("Proxy URL (empty = direct)")}</Label>
                  <Input
                    className="font-mono text-xs w-56"
                    readOnly={!admin}
                    value={ex.proxy}
                    onChange={(e) => dispatch({ type: "execFieldChanged", patch: { proxy: e.target.value } })}
                  />
                </div>
                <div className="mt-4 flex items-center gap-2 text-sm">
                  <Checkbox
                    aria-label={t("Use recording proxy")}
                    checked={ex.use_recording_proxy}
                    disabled={!admin}
                    onCheckedChange={(v) => dispatch({ type: "execFieldChanged", patch: { use_recording_proxy: !!v } })}
                  />
                  {t("Use recording proxy")}
                </div>
              </div>
            </div>
          )}

          {kind !== "shell" && (
            <div className="flex items-center gap-3">
              <div className="grid gap-1.5">
                <Label className="text-xs">{t("Timeout (ms, empty = default)")}</Label>
                <Input
                  type="number"
                  className="w-32"
                  readOnly={!admin}
                  value={ex.timeout_ms}
                  onChange={(e) => dispatch({ type: "execFieldChanged", patch: { timeout_ms: e.target.value } })}
                />
              </div>
            </div>
          )}

          {kind !== "shell" && (
            <div className="grid gap-1.5">
              <Label className="text-xs">
                {kind === "http"
                  ? t("Parameter JSON Schema (required for http tools, must include properties)")
                  : t("Parameter JSON Schema (empty = a thin {args} shell is generated automatically)")}
              </Label>
              <Textarea
                className="font-mono text-xs"
                rows={4}
                readOnly={!admin}
                value={schemaText}
                placeholder={'{"type":"object","properties":{"target":{"type":"string"}},"required":["target"]}'}
                onChange={(e) => dispatch({ type: "formFieldChanged", patch: { schemaText: e.target.value } })}
              />
            </div>
          )}

          <div className="grid gap-1.5">
            <Label className="text-muted-foreground text-xs">{t("Bind agents")}</Label>
            <div className="flex flex-wrap gap-3">
              {agents.map((a) => (
                <div key={a.key} className="flex items-center gap-2 text-sm">
                  <Checkbox
                    aria-label={a.name}
                    checked={bound.includes(a.key)}
                    disabled={!admin}
                    onCheckedChange={() => dispatch({ type: "agentToggled", agent: a.key })}
                  />
                  {a.name}
                  <span className="text-muted-foreground font-mono text-xs">{a.key}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2 text-sm">
              <Switch
                aria-label={t("Enable")}
                checked={enabled}
                disabled={!admin}
                onCheckedChange={(v) => dispatch({ type: "formFieldChanged", patch: { enabled: v } })}
              />
              {t("Enable")}
            </div>
            {kind !== "shell" && (
              <div className="flex items-center gap-2 text-sm">
                <Switch
                  aria-label={t("deferred (enable only for many rarely-used tools)")}
                  checked={deferred}
                  disabled={!admin}
                  onCheckedChange={(v) => dispatch({ type: "formFieldChanged", patch: { deferred: v } })}
                />
                {t("deferred (enable only for many rarely-used tools)")}
              </div>
            )}
          </div>

          {admin && kind !== "shell" && (
            <div className="grid gap-1.5 rounded-md border p-3">
              <Label className="text-xs font-medium">{t("Test run (uses the current form, nothing is saved)")}</Label>
              <Textarea
                className="font-mono text-xs"
                rows={2}
                value={paramsText}
                placeholder={t('Sample params JSON, e.g. {"target":"example.com"}')}
                onChange={(e) => dispatch({ type: "testChanged", patch: { paramsText: e.target.value } })}
              />
              <div>
                <Button size="sm" variant="outline" onClick={runTest} disabled={testMutation.isPending}>
                  <PlayIcon /> {testMutation.isPending ? t("Running…") : t("Test run")}
                </Button>
              </div>
              {testResult && (
                <pre
                  className={
                    "max-h-64 overflow-auto whitespace-pre-wrap break-words rounded bg-muted p-2 font-mono text-xs " +
                    (testResult.is_error ? "text-destructive" : "")
                  }
                >
                  {testResult.output || t("(no output)")}
                </pre>
              )}
            </div>
          )}
        </div>

        {admin && (
          <>
            <Separator />
            <div className="flex items-center gap-2 p-4">
              <Button size="sm" onClick={save} disabled={saveMutation.isPending || (!isNew && !ready)}>
                <SaveIcon /> {isNew ? t("Create") : t("Save")}
              </Button>
              {!isNew && (
                <Button size="sm" variant="outline" className="text-destructive" onClick={del} disabled={!canDelete}>
                  <Trash2Icon /> {t("Delete")}
                </Button>
              )}
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}
