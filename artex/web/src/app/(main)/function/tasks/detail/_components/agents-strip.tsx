"use client";

import * as React from "react";

import {
  ArrowUpRightIcon,
  BotIcon,
  BrainIcon,
  FileTextIcon,
  LightbulbIcon,
  type LucideIcon,
  MessageCircleQuestionIcon,
  RadioIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  TargetIcon,
  UserIcon,
} from "lucide-react";

import { t } from "@/i18n";
import { agentSession, agentStep, type IdleState, idleReason, roleName, shortModel } from "@/lib/agents-at-work";
import { formatDurationMs } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import { type Tone, toneClasses } from "@/lib/status";
import type { TaskStatus, WorkingAgent, WorkingAgents } from "@/lib/types";
import { cn } from "@/lib/utils";

// The icons are those of the Sessions tab, where a role has one there.
const roleLooks: Record<string, { icon: LucideIcon; tone: Tone }> = {
  mainagent: { icon: UserIcon, tone: "slate" },
  goals: { icon: TargetIcon, tone: "green" },
  planner: { icon: BrainIcon, tone: "violet" },
  dreamer: { icon: LightbulbIcon, tone: "amber" },
  worker: { icon: RadioIcon, tone: "blue" },
  judge: { icon: ShieldCheckIcon, tone: "red" },
  reporter: { icon: FileTextIcon, tone: "green" },
  retester: { icon: RotateCcwIcon, tone: "blue" },
  btw: { icon: MessageCircleQuestionIcon, tone: "slate" },
};

// Every card and the note that replaces them are this high, so the graph below stays
// where it is while agents come and go.
const ROW = "h-27";

export function AgentsStrip({
  answer,
  stale,
  taskStatus,
  idle,
  onLocate,
  onOpenSession,
}: {
  answer: WorkingAgents | undefined;
  stale: boolean;
  taskStatus: TaskStatus;
  /** What the page knows about a running hunt without an agent at work. */
  idle: IdleState;
  onLocate: (intentId: string) => void;
  onOpenSession: (key: string) => void;
}) {
  const agents = answer?.agents ?? [];
  const status = answer?.status ?? taskStatus;
  const noConnection = stale && (
    <span role="status" className="truncate text-amber-600 dark:text-amber-400">
      {t("No connection. This is the last known state.")}
    </span>
  );
  if (agents.length === 0) {
    const running = status === "running";
    return (
      <div
        role="status"
        className={cn(
          "flex shrink-0 flex-col items-center justify-center rounded-xl border border-dashed px-4 text-center text-muted-foreground text-sm",
          running ? cn(ROW, "mt-6") : "py-2.5",
        )}
      >
        {answer ? idleReason(status, idle) : stale ? t("Failed to load") : t("Loading…")}
        {answer && noConnection}
      </div>
    );
  }
  return (
    <section aria-label={t("Agents at work")} className="shrink-0">
      <div className="flex h-6 items-start justify-between gap-3 text-muted-foreground text-xs">
        <span className="truncate">
          {agents.length === 1 ? t("1 agent at work") : t("{count} agents at work", { count: agents.length })}
        </span>
        {noConnection}
      </div>
      <ul className="-mx-1 flex gap-3 overflow-x-auto px-1 [scrollbar-width:thin]">
        {agents.map((agent) => (
          <AgentCard key={agent.key} agent={agent} onLocate={onLocate} onOpenSession={onOpenSession} />
        ))}
      </ul>
    </section>
  );
}

function AgentCard({
  agent,
  onLocate,
  onOpenSession,
}: {
  agent: WorkingAgent;
  onLocate: (intentId: string) => void;
  onOpenSession: (key: string) => void;
}) {
  const { icon: Icon, tone } = roleLooks[agent.role] ?? { icon: BotIcon, tone: "slate" };
  const name = agent.node_id ? `${roleName(agent.role)} #${agent.node_id}` : roleName(agent.role);
  const step = agentStep(agent);
  const session = agentSession(agent);
  const intent = agent.role === "worker" ? agent.node_id : undefined;
  const content = (
    <>
      <span className="flex items-center gap-2">
        <span
          className={cn(
            "relative flex size-7 shrink-0 items-center justify-center rounded-lg border",
            toneClasses[tone],
          )}
        >
          <Icon className="size-3.5" />
        </span>
        <span className="flex min-w-0 flex-1 flex-col leading-tight">
          {/* The time and the session button lie over the end of this line. */}
          <span className={cn("truncate font-semibold text-[13px]", session ? "pr-16" : "pr-10")}>{name}</span>
          <ModelName model={agent.model} answered={agent.answered} />
        </span>
      </span>
      {agent.title && (
        <span className="mt-1.5 truncate font-medium text-xs" title={agent.title}>
          {agent.title}
        </span>
      )}
      <span
        key={`${step.kind} ${step.tool ?? ""} ${step.text}`}
        className={cn(
          "fade-in-0 mt-1 line-clamp-2 animate-in text-muted-foreground text-xs leading-4 duration-300 motion-reduce:animate-none",
          step.tool ? "break-all" : "break-words",
          step.kind === "approval" && "font-medium text-amber-600 dark:text-amber-400",
        )}
        title={[step.tool, step.text].filter(Boolean).join(" ")}
      >
        {step.kind === "thinking" && <ThinkingDots />}
        {step.tool && <span className="mr-1 font-medium font-mono text-[11px] text-foreground">{step.tool}</span>}
        {step.text}
      </span>
    </>
  );
  const box = "flex size-full min-w-0 flex-col px-3 py-2 text-left";
  return (
    <li
      className={cn(
        "fade-in-0 relative min-w-66 max-w-80 flex-1 animate-in overflow-hidden rounded-xl border bg-card duration-300 motion-reduce:animate-none",
        ROW,
      )}
    >
      {intent ? (
        <button
          type="button"
          className={cn(
            box,
            "cursor-pointer rounded-xl outline-none transition-colors hover:bg-accent/60 focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset",
          )}
          onClick={() => onLocate(intent)}
        >
          {content}
          <span className="sr-only">{t("Show intent #{id} in the graph", { id: intent })}</span>
        </button>
      ) : (
        <div className={box}>{content}</div>
      )}
      <div className="pointer-events-none absolute top-1.5 right-2 flex h-5 items-center gap-1 text-muted-foreground">
        {step.kind !== "waiting" && <Elapsed since={agent.since} />}
        {session && (
          <button
            type="button"
            className="pointer-events-auto relative flex size-5 items-center justify-center rounded-md outline-none transition-colors before:absolute before:-inset-2 hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
            title={t("Open its session")}
            aria-label={t("Open the session of {agent}", { agent: name })}
            onClick={() => onOpenSession(session)}
          >
            <ArrowUpRightIcon className="size-3.5" />
          </button>
        )}
      </div>
      <span
        aria-hidden
        className={cn(
          "absolute inset-x-0 bottom-0 h-0.5 overflow-hidden bg-primary/15 transition-opacity duration-500 motion-reduce:transition-none",
          step.kind === "tool" ? "opacity-100" : "opacity-0",
        )}
      >
        <span className="block h-full w-1/3 animate-[agent-run_2.4s_ease-in-out_infinite] rounded-full bg-primary/70 motion-reduce:w-full motion-reduce:animate-none" />
      </span>
    </li>
  );
}

function ModelName({ model, answered }: { model: string; answered: boolean }) {
  if (!model) return <span className="truncate text-[11px] text-muted-foreground">{t("not answered yet")}</span>;
  return (
    <span
      className="truncate text-[11px] text-muted-foreground"
      title={answered ? model : t("{model} is set for this agent. It has not answered yet.", { model })}
    >
      {shortModel(model)}
      {!answered && ` · ${t("not answered yet")}`}
    </span>
  );
}

function ThinkingDots() {
  return (
    <span aria-hidden className="mr-1.5 inline-flex gap-0.5 align-middle">
      {[0, 200, 400].map((delay) => (
        <span
          key={delay}
          className="size-1 animate-pulse rounded-full bg-primary motion-reduce:animate-none"
          style={{ animationDelay: `${delay}ms`, animationDuration: "1.4s" }}
        />
      ))}
    </span>
  );
}

// Elapsed counts up from since. A server clock ahead of the browser's gives 0s.
function Elapsed({ since }: { since: string }) {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    setNow(Date.now());
    return setVisibleInterval(() => setNow(Date.now()), 1000);
  }, []);
  const start = Date.parse(since);
  if (!Number.isFinite(start)) return null;
  return <span className="text-[11px] tabular-nums">{formatDurationMs(Math.max(0, now - start))}</span>;
}
