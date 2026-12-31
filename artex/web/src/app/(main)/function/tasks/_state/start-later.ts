import type { HuntSchedule, HuntWhen } from "@/lib/types";

import type { CreateTaskForm } from "./create-task-sheet.reducer";
import type { ProgramTaskAction } from "./program-task.reducer";

const pad = (n: number) => String(n).padStart(2, "0");

// laterFrom is what "Start later" begins with: the next full hour here, once.
export function laterFrom(now: Date): HuntWhen {
  const next = new Date(now.getTime() + 3_600_000);
  const day = `${next.getFullYear()}-${pad(next.getMonth() + 1)}-${pad(next.getDate())}`;
  return {
    at: `${day}T${pad(next.getHours())}:00`,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
    repeat: "once",
  };
}

// scheduleInForm is a stored schedule as the New hunt form shows it: the reverse of api.createTask.
export function scheduleInForm({ id, name, starts_at, timezone, repeat, body, form }: HuntSchedule): {
  when: HuntWhen;
  form: Partial<CreateTaskForm>;
  program: ProgramTaskAction;
} {
  return {
    when: { id, at: starts_at, timezone, repeat },
    program: {
      type: "restored",
      program: { platform: body.platform, handle: body.handle, name: form?.program ?? body.handle },
      input: body,
    },
    form: {
      name,
      categoryID: body.category_id ?? undefined,
      description: body.description,
      goal: body.goal,
      sourceTaskIDs: body.source_task_ids ?? [],
      companyIDs: body.company_ids ?? [],
      llmProfileIDs: (body.llm_profile_ids ?? []).map(String),
      llmRotate: body.llm_rotate ?? false,
      timeoutMin: body.timeout_minutes ? String(body.timeout_minutes) : "",
      heartbeatMin: String((body.plan_heartbeat_seconds ?? 600) / 60),
      seedFirstIntent: body.seed_first_intent ?? false,
      taskMode: body.task_mode ?? "goal",
      coverageProfile: body.coverage_profile ?? "web_api",
      coverageEnabled: body.coverage_enabled ?? true,
      interceptRules: body.intercept_rules ?? [],
      targetGateMode: body.target_gate == null ? "auto" : body.target_gate ? "on" : "off",
      turbo: body.turbo,
      autoOpenHosts: body.auto_open_hosts ?? false,
      noAccounts: body.no_accounts ?? false,
      bugHunt: body.bug_hunt ?? true,
      credentials: (body.credentials ?? []).map((c) => ({ ...c, note: c.note ?? "" })),
    },
  };
}
