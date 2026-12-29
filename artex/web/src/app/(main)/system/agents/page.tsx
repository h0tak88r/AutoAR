"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { AgentEditor } from "@/components/agent-editor";
import { AgentModelBadge, DreamerCard, useDreamer } from "@/components/autoar-agent-model";
import { ReadErrorNotice } from "@/components/read-error-notice";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import { isAdmin } from "@/lib/roles";
import type { Agent } from "@/lib/types";

import { createAgentDialogReducer, initialCreateAgentDialogState } from "./_state/create-agent-dialog.reducer";

// AgentGridCard is one clickable tile opening the agent's editor drawer. Custom
// (non-builtin) agents get a delete button.
function AgentGridCard({
  agent,
  canDelete,
  onOpen,
  onDeleted,
}: {
  agent: Agent;
  canDelete: boolean;
  onOpen: () => void;
  onDeleted: () => void;
}) {
  const admin = isAdmin(useCurrentUser().role);
  async function del() {
    if (!canDelete) return;
    try {
      await api.deleteAgent(agent.key);
      toast.success(t('Agent "{name}" deleted', { name: agent.name }));
      onDeleted();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  }
  return (
    <div className="hover:border-primary/50 group relative flex flex-col gap-2 rounded-lg border p-4 transition-colors">
      <button type="button" onClick={onOpen} className="flex flex-col gap-2 text-start">
        <div className="flex flex-wrap items-center gap-2">
          <Bot className="text-muted-foreground size-4" />
          <span className="text-sm font-medium">{agent.name}</span>
          <span className="text-muted-foreground font-mono text-xs">{agent.key}</span>
          {agent.builtin ? (
            <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
              {t("Built-in")}
            </Badge>
          ) : (
            <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
              {t("Custom")}
            </Badge>
          )}
          {!agent.enabled && (
            <Badge variant="outline" className="text-destructive px-1.5 py-0 text-[10px]">
              {t("Disabled")}
            </Badge>
          )}
        </div>
        <p className="text-muted-foreground line-clamp-2 min-h-8 text-xs">
          {agent.description ? agent.description : t("(no description)")}
        </p>
        <div className="text-muted-foreground flex flex-wrap gap-1.5 text-[10px]">
          <span className="rounded border px-1.5 py-0.5">MCP {agent.mcp_count ?? 0}</span>
          <span className="rounded border px-1.5 py-0.5">{t("Skill {count}", { count: agent.skill_count ?? 0 })}</span>
          <span className="rounded border px-1.5 py-0.5">{t("Tools {count}", { count: agent.tool_count ?? 0 })}</span>
          <AgentModelBadge agentKey={agent.key} />
        </div>
      </button>
      {admin && !agent.builtin && (
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button
              variant="ghost"
              size="icon-sm"
              className="text-muted-foreground hover:text-destructive absolute top-2 end-2 opacity-0 transition-opacity group-hover:opacity-100"
              aria-label={t("Delete agent")}
            >
              <Trash2Icon className="size-3.5" />
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{t('Delete agent "{name}"?', { name: agent.name })}</AlertDialogTitle>
              <AlertDialogDescription>
                {t(
                  "This also deletes its prompt, variables, visibility and tool bindings. This action cannot be undone.",
                )}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
              <AlertDialogAction onClick={del} disabled={!canDelete}>
                {t("Delete")}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </div>
  );
}

function CreateAgentDialog({ onCreated }: { onCreated: (key: string) => void }) {
  const [state, dispatch] = React.useReducer(createAgentDialogReducer, initialCreateAgentDialogState);
  const { open, form } = state;
  const { key, name, description } = form;
  const createAgent = useMutation({
    mutationFn: () => api.createAgent(key.trim(), name.trim(), description.trim()),
    onSuccess: (a) => {
      toast.success(t('Agent "{name}" created', { name: a.name }));
      dispatch({ type: "created" });
      onCreated(a.key);
    },
    onError: (e) => toast.error(t("Create failed: {error}", { error: e.message })),
  });
  const busy = createAgent.isPending;

  const keyOk = /^[a-z][a-z0-9_]*$/.test(key.trim());
  const canCreate = keyOk && name.trim().length > 0 && !busy;

  return (
    <Dialog open={open} onOpenChange={(o) => dispatch({ type: "openChanged", open: o })}>
      <DialogTrigger asChild>
        <Button size="sm">
          <PlusIcon /> {t("Create agent")}
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("Create custom agent")}</DialogTitle>
          <DialogDescription>
            {t(
              "Create a conversational assistant. The key is the internal identifier and cannot change after creation; the name and description are for identification.",
            )}
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 py-2">
          <div className="grid gap-1.5">
            <Label htmlFor="agent-key">{t("Key")}</Label>
            <Input
              id="agent-key"
              placeholder={t("e.g. research_helper")}
              value={key}
              onChange={(e) => dispatch({ type: "formFieldChanged", patch: { key: e.target.value } })}
              className="font-mono"
            />
            {key.length > 0 && !keyOk && (
              <span className="text-destructive text-xs">
                {t("Must start with a lowercase letter; only lowercase letters/digits/underscores")}
              </span>
            )}
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-name">{t("Name")}</Label>
            <Input
              id="agent-name"
              placeholder={t("e.g. Research assistant")}
              value={name}
              onChange={(e) => dispatch({ type: "formFieldChanged", patch: { name: e.target.value } })}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-desc">{t("Description")}</Label>
            <Textarea
              id="agent-desc"
              placeholder={t("One line on what this agent does")}
              rows={2}
              value={description}
              onChange={(e) => dispatch({ type: "formFieldChanged", patch: { description: e.target.value } })}
            />
          </div>
        </div>
        <DialogFooter>
          <Button onClick={() => createAgent.mutate()} disabled={!canCreate}>
            {t("Create")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default function AgentsPage() {
  const admin = isAdmin(useCurrentUser().role);
  const [editKey, setEditKey] = React.useState<string | null>(null);

  const queryClient = useQueryClient();
  const agentsQuery = useQuery({ queryKey: queryKeys.agents(), queryFn: api.agents });
  const agents = agentsQuery.data ?? [];
  const dreamer = useDreamer();
  const agentsSeen = useReadState(queryKeys.agents(), { silent: true }).seen;
  const reload = React.useCallback(() => {
    void refreshQueries(queryClient, { queryKey: queryKeys.agents() });
  }, [queryClient]);

  const editing = agents.find((a) => a.key === editKey) ?? null;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("Agent")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("Prompts/configs for built-in agents, plus creating and managing custom conversational agents")}
          </p>
        </div>
        {admin && (
          <CreateAgentDialog
            onCreated={(key) => {
              reload();
              setEditKey(key);
            }}
          />
        )}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Agent list")}</CardTitle>
          <CardDescription>
            {agentsQuery.data !== undefined && t("{count} total", { count: agents.length + (dreamer ? 1 : 0) })}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {agentsQuery.isError && (
            <div className="pb-3">
              <ReadErrorNotice error={agentsQuery.error} onRetry={() => void agentsQuery.refetch()} />
            </div>
          )}
          {agentsQuery.data === undefined ? (
            !agentsQuery.isError && <p className="text-muted-foreground py-6 text-center text-sm">{t("Loading…")}</p>
          ) : agents.length === 0 ? (
            <p className="text-muted-foreground py-6 text-center text-sm">{t("(no agents)")}</p>
          ) : (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {agents.map((a) => (
                <AgentGridCard
                  key={a.key}
                  agent={a}
                  canDelete={agentsSeen}
                  onOpen={() => setEditKey(a.key)}
                  onDeleted={reload}
                />
              ))}
              <DreamerCard />
            </div>
          )}
        </CardContent>
      </Card>

      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditKey(null)}>
        <SheetContent
          side="right"
          className="flex flex-col gap-0 p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-2xl"
        >
          {editing && (
            <>
              <SheetHeader className="px-4">
                <SheetTitle className="flex items-center gap-2">
                  {editing.name}
                  <span className="text-muted-foreground font-mono text-xs">{editing.key}</span>
                  {!editing.builtin && (
                    <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                      {t("Custom")}
                    </Badge>
                  )}
                </SheetTitle>
                <SheetDescription>
                  {editing.description || t("Prompt, config, visible resources and tool bindings")}
                </SheetDescription>
              </SheetHeader>
              <AgentEditor agentKey={editing.key} onSaved={reload} />
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
