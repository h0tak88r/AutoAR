"use client";

import * as React from "react";

import { type Query, useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlusIcon, RefreshCwIcon, ServerIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { confirmDelete } from "@/components/autoar-confirm-delete";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries, writeQueryData } from "@/lib/query/client";
import { type ReadState, watchFreshRead } from "@/lib/query/fresh-read";
import { queryKeys } from "@/lib/query/keys";
import { retryToast, useReadState } from "@/lib/query/use-fresh-read";
import { useQueryErrorToast } from "@/lib/query/use-query-error-toast";
import type { MCPServer } from "@/lib/types";

import { formatMcpArgs, parseMcpArgs } from "./_state/mcp-args";
import { type FormState, initialMCPPageState, type MCPEditorTab, mcpPageReducer } from "./_state/mcp-page.reducer";

const VISIBILITY_TOAST = "mcp-visibility-failed";

export default function MCPPage() {
  const [state, dispatch] = React.useReducer(mcpPageReducer, initialMCPPageState);
  const { open, editing, tab, form } = state.editor; // editing null = add mode

  const queryClient = useQueryClient();
  const agentsQuery = useQuery({ queryKey: queryKeys.agents(), queryFn: api.agents });
  const agents = agentsQuery.data ?? [];
  useQueryErrorToast(agentsQuery, (message) => t("Load failed: {error}", { error: message }));
  const serversQuery = useQuery({ queryKey: queryKeys.mcpServers(), queryFn: api.mcpServers });
  const servers = serversQuery.data ?? [];
  const serversRead = useReadState(queryKeys.mcpServers());
  const serversFresh = serversRead.fresh;
  const visibilityQueries = useQueries({
    queries: servers.map((s) => ({
      queryKey: queryKeys.resourceVisibility("mcp", s.id),
      queryFn: () => api.resourceVisibility("mcp", s.id),
    })),
  });
  const visibility: Record<number, string[]> = {};
  servers.forEach((s, i) => {
    visibility[s.id] = visibilityQueries[i]?.data ?? [];
  });
  const [visibilityRead, setVisibilityRead] = React.useState<Record<number, ReadState>>({});
  const [visibilityFailed, setVisibilityFailed] = React.useState<Record<number, string>>({});
  React.useEffect(() => {
    const watch = watchFreshRead(
      queryClient,
      queryKeys.resourceVisibilityOf("mcp"),
      {
        onChange: (key, read) => {
          const id = Number(key[2]);
          setVisibilityRead((current) => ({ ...current, [id]: read }));
          if (read.fresh) {
            setVisibilityFailed((current) =>
              Object.fromEntries(Object.entries(current).filter(([k]) => Number(k) !== id)),
            );
          }
        },
        onFailed: (key, error) => setVisibilityFailed((current) => ({ ...current, [Number(key[2])]: error.message })),
      },
      { exact: false },
    );
    return () => {
      watch.stop();
      toast.dismiss(VISIBILITY_TOAST);
    };
  }, [queryClient]);
  const failedServers = servers.filter((s) => visibilityFailed[s.id] !== undefined);
  const failedIds = failedServers.map((s) => s.id).join(",");
  const visibilityFailure = failedServers.map((s) => `${s.name}: ${visibilityFailed[s.id]}`).join("; ");
  React.useEffect(() => {
    if (!visibilityFailure) {
      toast.dismiss(VISIBILITY_TOAST);
      return;
    }
    const failed = {
      queryKey: queryKeys.resourceVisibilityOf("mcp"),
      predicate: (query: Query) => failedIds.split(",").includes(String(query.queryKey[2])),
    };
    retryToast(VISIBILITY_TOAST, visibilityFailure, async () => {
      await queryClient.cancelQueries(failed);
      await queryClient.refetchQueries(failed);
    });
  }, [visibilityFailure, failedIds, queryClient]);
  const toolsQuery = useQuery({
    queryKey: queryKeys.mcpTools(editing?.id ?? 0),
    queryFn: () => api.mcpTools(editing?.id ?? 0),
    enabled: open && editing !== null,
  });
  useQueryErrorToast(toolsQuery, (message) => t("Load failed: {error}", { error: message }));
  const tools = editing ? (toolsQuery.data ?? []) : [];
  const toolsLoading = editing !== null && toolsQuery.isPending;

  const reload = () => {
    void refreshQueries(queryClient, { queryKey: queryKeys.agents() });
    void refreshQueries(queryClient, { queryKey: queryKeys.mcpServers() });
    void refreshQueries(queryClient, { queryKey: queryKeys.resourceVisibilityOf("mcp") });
  };

  const draft = React.useRef<FormState | null>(null);
  React.useEffect(() => {
    if (open && !editing) draft.current = form;
  }, [open, editing, form]);

  function setF(patch: Partial<FormState>) {
    if (!editing) draft.current = { ...form, ...patch };
    dispatch({ type: "formFieldChanged", patch });
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }
  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  function openAdd() {
    dispatch({ type: "newServerOpened" });
    if (draft.current) dispatch({ type: "formFieldChanged", patch: draft.current });
  }

  function openEdit(s: MCPServer) {
    if (!serversFresh) return;
    dispatch({
      type: "editServerOpened",
      server: s,
      form: {
        name: s.name,
        transport: s.transport,
        command: s.command ?? "",
        args: formatMcpArgs(s.args ?? []),
        url: s.url ?? "",
        env: envToText(s.env),
        insecure: s.insecure ?? false,
        timeoutSeconds: s.timeout_seconds ? String(s.timeout_seconds) : "",
        description: s.description ?? "",
        ask: s.ask ?? false,
      },
    });
  }

  const save = useMutation({
    mutationFn: (server: Parameters<typeof api.saveMcpServer>[0]) => api.saveMcpServer(server),
    gcTime: 0,
    onSettled: () => {
      save.reset();
    },
    onSuccess: (_, server) => {
      toast.success(server.id !== undefined ? t("Saved") : t("MCP server added"));
      if (server.id === undefined) draft.current = null;
      if (server.id === undefined) dispatch({ type: "editorChanged", patch: { open: false } });
      reload();
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  function saveForm() {
    if (!form.name.trim()) {
      toast.error(t("Please fill in the name"));
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error(t("Please fill in the command"));
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error(t("Please fill in the remote URL"));
      return;
    }
    const current = editing ? servers.find((s) => s.id === editing.id) : undefined;
    if (editing && (!serversFresh || !current)) return;
    const parsedArgs =
      form.transport === "stdio" ? parseMcpArgs(form.args) : { ok: true as const, args: [] as string[] };
    if (!parsedArgs.ok) {
      toast.error(t("Save failed: {error}", { error: parsedArgs.error }));
      return;
    }
    const base =
      form.transport !== "stdio"
        ? {
            transport: form.transport,
            url: form.url.trim(),
            command: "",
            args: [] as string[],
            env: parseEnv(form.env), // in remote mode env holds request headers
            insecure: form.insecure,
          }
        : {
            transport: "stdio" as const,
            command: form.command.trim(),
            args: parsedArgs.args,
            env: parseEnv(form.env),
            insecure: false,
          };
    save.mutate({
      ...(editing ? { id: editing.id } : {}),
      name: form.name.trim(),
      enabled: current ? current.enabled : true,
      description: form.description.trim(),
      ask: form.ask,
      ...(Number(form.timeoutSeconds) > 0 ? { timeout_seconds: Number(form.timeoutSeconds) } : {}),
      ...base,
    });
  }

  const refresh = useMutation({
    mutationFn: (id: number) => api.refreshMcpServer(id),
    onSuccess: (found, id) => {
      void writeQueryData(queryClient, queryKeys.mcpTools(id), found);
      toast.success(t("Found {count} tools", { count: found.length }));
      reload();
    },
    onError: (e) => toast.error(t("Refresh failed: {error}", { error: e.message })),
  });

  async function removeServer(s: MCPServer) {
    if (!serversRead.seen) return;
    if (!(await confirmDelete(s.name))) return;
    try {
      await api.deleteMcpServer(s.id);
      toast.success(t("Deleted: {name}", { name: s.name }));
      dispatch({ type: "editorChanged", patch: { open: false } });
      reload();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  }

  async function toggleEnabled(s: MCPServer) {
    if (!serversFresh) return;
    try {
      await api.saveMcpServer({ ...s, enabled: !s.enabled });
      reload();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  const canToggleVisibility = (serverId: number, on: boolean) =>
    on ? !!visibilityRead[serverId]?.seen : !!visibilityRead[serverId]?.fresh && serversFresh;
  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const on = (visibility[serverId] ?? []).includes(agentId);
    if (!canToggleVisibility(serverId, on)) return;
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      toast.success(
        on
          ? t('Revoked visibility from "{agent}"', { agent: agentName })
          : t('Granted visibility to "{agent}"', { agent: agentName }),
      );
      reload();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  function renderForm() {
    return (
      <div className="grid gap-4 py-4">
        <div className="grid gap-2">
          <Label>{t("Transport")}</Label>
          <div className="flex gap-2">
            <Button
              type="button"
              variant={form.transport === "stdio" ? "default" : "outline"}
              onClick={() => setF({ transport: "stdio" })}
            >
              {t("stdio (local)")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "http" ? "default" : "outline"}
              onClick={() => setF({ transport: "http" })}
            >
              {t("http (remote)")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "sse" ? "default" : "outline"}
              onClick={() => setF({ transport: "sse" })}
            >
              {t("sse (legacy)")}
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">{t("Name")}</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">{t("Command")}</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">{t("Arguments (space-separated)")}</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder="-y @modelcontextprotocol/server-filesystem /data"
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">{t("Remote URL")}</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="https://mcp.example.com/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            <div className="flex items-center gap-2 text-sm">
              <Checkbox
                aria-label={t("Skip TLS certificate verification (self-signed certs)")}
                checked={form.insecure}
                onCheckedChange={(v) => setF({ insecure: v === true })}
              />
              {t("Skip TLS certificate verification (self-signed certs)")}
            </div>
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio"
              ? t("Request headers (one KEY=VALUE per line, e.g. Authorization=Bearer xxx)")
              : t("Environment variables (one KEY=VALUE per line)")}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono"
            placeholder={form.transport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"}
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-timeout">{t("Request timeout (seconds, default 120)")}</Label>
          <Input
            id="m-timeout"
            type="number"
            min={5}
            placeholder="120"
            value={form.timeoutSeconds}
            onChange={(e) => setF({ timeoutSeconds: e.target.value })}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-about">{t("What it is for (the agents read it)")}</Label>
          <Input id="m-about" value={form.description} onChange={(e) => setF({ description: e.target.value })} />
        </div>
        <div className="flex items-start gap-2 text-sm">
          <Checkbox
            id="m-ask"
            className="mt-0.5"
            checked={form.ask}
            onCheckedChange={(v) => setF({ ask: v === true })}
          />
          <Label htmlFor="m-ask" className="block font-normal leading-snug">
            {t("Ask an admin before every call")}
            <span className="block text-muted-foreground text-xs">
              {t("For phone numbers, mailboxes, sign-ups and payments. Needs AUTOAR_HUNT_ALLOW_SENSITIVE=1.")}
            </span>
          </Label>
        </div>
      </div>
    );
  }

  function renderTools() {
    return (
      <div className="flex flex-col gap-3 py-4">
        <div className="flex items-center justify-between">
          <span className="text-muted-foreground text-sm">{t("{count} tools", { count: tools.length })}</span>
          <Button
            size="sm"
            variant="outline"
            disabled={refresh.isPending}
            onClick={() => editing && refresh.mutate(editing.id)}
          >
            <RefreshCwIcon className={refresh.isPending ? "animate-spin" : ""} /> {t("Refresh")}
          </Button>
        </div>
        {toolsLoading ? (
          <p className="text-muted-foreground text-sm">{t("Loading…")}</p>
        ) : tools.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No tools discovered yet; click refresh to fetch again.")}</p>
        ) : (
          <div className="flex flex-col divide-y">
            {tools.map((tool) => (
              <div key={tool.name} className="py-2.5">
                <code className="font-mono text-sm">{tool.name}</code>
                {tool.description && (
                  <p className="text-muted-foreground mt-0.5 text-xs leading-relaxed">{tool.description}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">MCP</h1>
        <p className="text-muted-foreground text-sm">{t("External MCP tool servers · visibility granted per agent")}</p>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          onClick={openAdd}
          className="text-foreground/70 border-foreground/70 hover:bg-muted/60 hover:shadow-sm flex min-h-[116px] flex-col items-center justify-center gap-2 rounded-xl border border-dashed transition"
        >
          <PlusIcon className="size-6" />
          <span className="text-sm">{t("Add MCP")}</span>
        </button>

        {servers.map((s) => (
          <Card
            key={s.id}
            onClick={(e) => {
              if (e.target instanceof Element && e.target.closest("[data-card-click-ignore]")) return;
              openEdit(s);
            }}
            className="hover:border-primary/60 cursor-pointer gap-3 transition hover:shadow-sm"
          >
            <CardHeader className="gap-2">
              <div className="flex min-w-0 items-center gap-2">
                <ServerIcon className="text-muted-foreground size-4 shrink-0" />
                <CardTitle className="truncate text-base">{s.name}</CardTitle>
                <div className="ms-auto flex shrink-0 items-center gap-2" data-card-click-ignore>
                  <Switch
                    checked={s.enabled}
                    disabled={!serversFresh}
                    onCheckedChange={() => toggleEnabled(s)}
                    aria-label={t("Enable")}
                  />
                  <Button
                    size="icon"
                    variant="outline"
                    aria-label={t("Delete")}
                    disabled={!serversRead.seen}
                    onClick={() => removeServer(s)}
                  >
                    <Trash2Icon className="text-destructive" />
                  </Button>
                </div>
              </div>
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <Badge variant="outline" className="uppercase" lang="en">
                  {s.transport}
                </Badge>
                {s.ask && <Badge variant="outline">{t("Asks first")}</Badge>}
                {s.last_connect_ok === false ? (
                  <Badge
                    variant="destructive"
                    className="max-w-full truncate font-normal"
                    title={s.last_connect_err ?? t("connect failed")}
                  >
                    {t("down: {error}", {
                      error: s.last_connect_err ? s.last_connect_err.slice(0, 60) : t("connect failed"),
                    })}
                  </Badge>
                ) : s.last_connect_ok === true ? (
                  <Badge variant="secondary" className="font-normal">
                    {t("ok {time}", {
                      time: s.last_connect_at ? new Date(s.last_connect_at).toLocaleTimeString(intlLocale) : "",
                    })}
                  </Badge>
                ) : (
                  <Badge variant="outline" className="text-muted-foreground font-normal">
                    {t("not connected yet")}
                  </Badge>
                )}
              </div>
            </CardHeader>
            <CardContent className="grid gap-3">
              <p className="text-muted-foreground text-sm">
                {s.tools && s.tools.length > 0
                  ? t("{count} tools", { count: s.tools.length })
                  : t("No tools discovered yet")}
              </p>
              <div className="grid gap-2" data-card-click-ignore>
                <span className="text-muted-foreground text-xs">{t("Visibility (granted per agent)")}</span>
                <div className="flex flex-wrap gap-x-4 gap-y-2">
                  {agents.map((a) => (
                    <div key={a.key} className="flex items-center gap-2 text-sm">
                      <Checkbox
                        aria-label={a.name}
                        checked={(visibility[s.id] ?? []).includes(a.id)}
                        disabled={!canToggleVisibility(s.id, (visibility[s.id] ?? []).includes(a.id))}
                        onCheckedChange={() => toggleVisibility(s.id, a.id, a.name)}
                      />
                      {a.name}
                    </div>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Sheet open={open} onOpenChange={(next) => dispatch({ type: "editorChanged", patch: { open: next } })}>
        <SheetContent side="right" className="data-[side=right]:w-full data-[side=right]:sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>{editing ? editing.name : t("Add MCP server")}</SheetTitle>
            <SheetDescription>{t("stdio (local process) or http (remote Streamable HTTP)")}</SheetDescription>
          </SheetHeader>

          {editing ? (
            <Tabs
              value={tab}
              onValueChange={(v) => dispatch({ type: "editorChanged", patch: { tab: v as MCPEditorTab } })}
              className="flex min-h-0 flex-1 flex-col px-4"
            >
              <TabsList>
                <TabsTrigger value="config">{t("Config")}</TabsTrigger>
                <TabsTrigger value="tools">
                  {tools.length ? t("Tools ({count})", { count: tools.length }) : t("Tools")}
                </TabsTrigger>
              </TabsList>
              <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                {renderForm()}
                <div className="flex gap-2 pt-2 pb-6">
                  <Button onClick={saveForm} disabled={save.isPending || (editing !== null && !serversFresh)}>
                    {t("Save")}
                  </Button>
                </div>
              </TabsContent>
              <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto">
                {renderTools()}
              </TabsContent>
            </Tabs>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
              {renderForm()}
              <div className="pt-2 pb-6">
                <Button onClick={saveForm} disabled={save.isPending || (editing !== null && !serversFresh)}>
                  <PlusIcon /> {t("Add")}
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
