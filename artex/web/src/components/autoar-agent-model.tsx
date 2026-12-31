"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, ChevronsUpDownIcon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Command, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { isAdmin } from "@/lib/roles";
import type { AgentModel, ModelChoice, ModelProvider } from "@/lib/types";
import { cn } from "@/lib/utils";

const AUTOMATIC = "automatic";
const OWN_PROFILE = "profile"; // a model added on the page LLM
const DREAMER = "dreamer"; // the engine does not list it as an agent
// They have a model of their own also without a choice, so the one of a hunt does not reach them.
const PLANNING = ["goals", "planner", DREAMER];

const useAgentModels = () => useQuery({ queryKey: queryKeys.agentModels(), queryFn: api.agentModels });

/** A model with who serves it: Vercel · deepseek/deepseek-v4.1-flash. */
export function modelText(providers: ModelProvider[], { provider, model }: ModelChoice): string {
  const by = providers.find((p) => p.id === provider);
  const name = by?.models?.find((m) => m.id === model)?.name ?? model;
  return by && by.id !== OWN_PROFILE ? `${by.name} · ${name}` : name;
}

/** The model of an agent, for its tile. */
export function AgentModelBadge({ agentKey }: { agentKey: string }) {
  const { data } = useAgentModels();
  const agent = data?.agents.find((a) => a.key === agentKey);
  return agent ? <AgentModelLabel providers={data?.providers ?? []} agent={agent} /> : null;
}

export function AgentModelLabel({ providers, agent }: { providers: ModelProvider[]; agent: AgentModel }) {
  const { provider, model } = agent.provider ? agent : agent.usual;
  const full = modelText(providers, { provider, model });
  const own = provider === OWN_PROFILE;
  const short = own ? full : model.slice(model.lastIndexOf("/") + 1);
  const by = providers.find((p) => p.id === provider)?.name;
  return (
    <span
      className={cn(
        "max-w-full truncate rounded border px-1.5 py-0.5",
        agent.trouble && "border-destructive/50 text-destructive",
      )}
      title={
        agent.trouble ? `${full}. ${t("It does not answer right now: {reason}.", { reason: agent.trouble })}` : full
      }
    >
      {agent.provider ? (own || !by ? short : `${short} · ${by}`) : t("Automatic: {model}", { model: short })}
    </span>
  );
}

const tokens = (n: number) => (n >= 1_000_000 ? `${Math.round(n / 100_000) / 10}M` : `${Math.round(n / 1000)}K`);

function ModelPicker({
  provider,
  model,
  disabled,
  onPick,
}: {
  provider: ModelProvider;
  model: string;
  disabled: boolean;
  onPick: (model: string) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [typed, setTyped] = React.useState("");
  const listed = useQuery({
    queryKey: queryKeys.providerModels(provider.id),
    queryFn: () => api.providerModels(provider.id),
    enabled: open && provider.lists,
    staleTime: 300_000,
  });
  const models = provider.models ?? listed.data ?? [];
  const other = typed.trim();
  const pick = (id: string) => {
    onPick(id);
    setTyped("");
    setOpen(false);
  };
  return (
    <Popover open={open} onOpenChange={setOpen} modal>
      <PopoverTrigger asChild>
        <Button
          id="agent-model"
          variant="outline"
          size="sm"
          title={model}
          disabled={disabled}
          className="w-full justify-between font-normal sm:w-60"
        >
          <span className={cn("truncate", !model && "text-muted-foreground")}>
            {model ? (models.find((m) => m.id === model)?.name ?? model) : t("Choose a model")}
          </span>
          <ChevronsUpDownIcon className="opacity-50" />
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-104 max-w-[calc(100vw-2rem)] p-0" align="start">
        <Command>
          <CommandInput value={typed} onValueChange={setTyped} placeholder={t("Search, or type a model")} />
          <CommandList>
            {listed.isLoading && <p className="p-3 text-muted-foreground text-xs">{t("Loading…")}</p>}
            {listed.isError && <p className="p-3 text-destructive text-xs">{listed.error.message}</p>}
            <CommandGroup>
              {models.map((m) => (
                <CommandItem key={m.id} value={m.name ?? m.id} onSelect={() => pick(m.id)}>
                  <span className="min-w-0 flex-1 break-all font-mono text-xs">{m.name ?? m.id}</span>
                  {!!m.context && (
                    <span className="shrink-0 text-[10px] text-muted-foreground">
                      {t("Context: {size}", { size: tokens(m.context) })}
                    </span>
                  )}
                </CommandItem>
              ))}
              {other && provider.id !== OWN_PROFILE && !models.some((m) => m.id === other) && (
                <CommandItem forceMount value={`= ${other}`} onSelect={() => pick(other)}>
                  <span className="break-all">{t('Use "{model}"', { model: other })}</span>
                </CommandItem>
              )}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}

function AgentModelForm({ providers, agent }: { providers: ModelProvider[]; agent: AgentModel }) {
  const queryClient = useQueryClient();
  const admin = isAdmin(useCurrentUser().role);
  const [choice, setChoice] = React.useState<ModelChoice>({ provider: agent.provider, model: agent.model });
  const provider = providers.find((p) => p.id === choice.provider);
  const changed = choice.provider !== agent.provider || choice.model !== agent.model;
  const save = useMutation({
    mutationFn: () => api.setAgentModel(agent.key, choice),
    onSuccess: ({ note }) => {
      if (note) toast.warning(note);
      else if (choice.provider)
        toast.success(
          t("Saved. {name} uses it from its next run, also in AutoAi runs under way.", { name: agent.name }),
        );
      else toast.success(t("Saved. {name} uses the automatic model again.", { name: agent.name }));
      return refreshQueries(queryClient, { queryKey: queryKeys.agentModels() });
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const usual = modelText(providers, agent.usual);
  let about: string;
  if (!choice.provider) {
    about = PLANNING.includes(agent.key)
      ? t("Right now that is {model}.", { model: usual })
      : t("The model chosen for the AutoAi run or chat, if there is one. Otherwise {model} right now.", {
          model: usual,
        });
  } else if (!changed && agent.trouble) {
    about = t("It does not answer right now: {reason}. The automatic model works in its place.", {
      reason: agent.trouble,
    });
  } else {
    about =
      choice.provider === OWN_PROFILE ? "" : t("While it does not answer, the automatic model works in its place.");
  }

  return (
    <div className="grid gap-3 rounded-md border p-3">
      <div className="flex flex-wrap items-end gap-3">
        <div className="grid gap-1.5">
          <Label htmlFor="agent-provider" className="text-xs">
            {t("Provider")}
          </Label>
          <Select
            value={choice.provider || AUTOMATIC}
            disabled={!admin}
            onValueChange={(v) => setChoice({ provider: v === AUTOMATIC ? "" : v, model: "" })}
          >
            <SelectTrigger id="agent-provider" size="sm" className="w-56">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={AUTOMATIC}>{t("Automatic")}</SelectItem>
              {providers.map((p) => (
                <SelectItem key={p.id} value={p.id} disabled={!p.ready}>
                  {p.ready ? p.name : t("{name} (no key yet)", { name: p.name })}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        {provider && (
          <div className="grid min-w-0 gap-1.5">
            <Label htmlFor="agent-model" className="text-xs">
              {t("Model")}
            </Label>
            <ModelPicker
              key={provider.id}
              provider={provider}
              model={choice.model}
              disabled={!admin}
              onPick={(model) => setChoice({ provider: provider.id, model })}
            />
          </div>
        )}
        <Button
          size="sm"
          variant="outline"
          onClick={() => save.mutate()}
          disabled={!admin || !changed || save.isPending || (!!choice.provider && !choice.model)}
        >
          <SaveIcon /> {t("Save model")}
        </Button>
      </div>
      {about && (
        <p className={cn("text-muted-foreground text-xs", !changed && agent.trouble && "text-destructive")}>{about}</p>
      )}
      {provider?.note && <p className="text-muted-foreground text-xs">{provider.note}</p>}
    </div>
  );
}

/** Provider and model of one agent. AutoAR keeps them, and saves them apart from the rest of the editor. */
export function AgentModelField({ agentKey }: { agentKey: string }) {
  const { data, error, isError, refetch } = useAgentModels();
  const agent = data?.agents.find((a) => a.key === agentKey);
  if (agent) {
    return (
      <AgentModelForm
        key={`${agentKey} ${agent.provider} ${agent.model}`}
        providers={data?.providers ?? []}
        agent={agent}
      />
    );
  }
  if (isError) return <ReadErrorNotice error={error} onRetry={() => void refetch()} />;
  return data ? null : <p className="text-muted-foreground text-xs">{t("Loading…")}</p>;
}

export const useDreamer = (): AgentModel | undefined => useAgentModels().data?.agents.find((a) => a.key === DREAMER);

/** The Dreamer's tile. Only its model can be chosen here: it is switched on in a hunt. */
export function DreamerCard() {
  const [open, setOpen] = React.useState(false);
  const providers = useAgentModels().data?.providers ?? [];
  const dreamer = useDreamer();
  if (!dreamer) return null;
  const about = t(
    "Reads the notes of an AutoAi run in the background and adds facts and open questions. You switch it on in a run.",
  );
  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="flex flex-col gap-2 rounded-lg border p-4 text-start transition-colors hover:border-primary/50"
      >
        <span className="flex flex-wrap items-center gap-2">
          <Bot className="size-4 text-muted-foreground" />
          <span className="font-medium text-sm">{dreamer.name}</span>
          <span className="font-mono text-muted-foreground text-xs">{dreamer.key}</span>
          <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
            {t("Built-in")}
          </Badge>
        </span>
        <span className="line-clamp-2 min-h-8 text-muted-foreground text-xs">{about}</span>
        <span className="flex flex-wrap gap-1.5 text-[10px] text-muted-foreground">
          <AgentModelLabel providers={providers} agent={dreamer} />
        </span>
      </button>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent
          side="right"
          className="flex flex-col gap-0 p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-2xl"
        >
          <SheetHeader className="px-4">
            <SheetTitle>{dreamer.name}</SheetTitle>
            <SheetDescription>{about}</SheetDescription>
          </SheetHeader>
          <div className="px-4 pb-4">
            <AgentModelField agentKey={DREAMER} />
          </div>
        </SheetContent>
      </Sheet>
    </>
  );
}
