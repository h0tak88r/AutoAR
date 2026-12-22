import type { HuntProgram, HuntProgramDetail, HuntTaskInput, HuntTestAccount } from "@/lib/types";

// The part of the New task form that starts from an AutoAR program. Its scope
// comes from AutoAR, so the form only narrows it.
export type ProgramTaskState = {
  program: HuntProgram | null;
  detail: HuntProgramDetail | null;
  detailError: string;
  /** null until they are loaded. */
  accounts: HuntTestAccount[] | null;
  accountsError: string;
  /** Ticked in-scope assets; all of them at first. */
  targets: ReadonlySet<string>;
  accountIDs: ReadonlySet<number>;
  name: string;
  goal: string;
  instructions: string;
  /** null until somebody edits them: the standard ones from AutoAR. */
  limits: string | null;
  workers: string;
  timeoutMin: string;
  /** The agents are not told what AutoAR already found. */
  blind: boolean;
};

type TextField = "name" | "goal" | "instructions" | "limits" | "workers" | "timeoutMin";

export type ProgramTaskAction =
  | { type: "programChosen"; program: HuntProgram | null }
  | { type: "detailLoaded"; detail: HuntProgramDetail }
  | { type: "detailFailed"; error: string }
  | { type: "accountsLoaded"; accounts: HuntTestAccount[] }
  | { type: "accountsFailed"; error: string }
  | { type: "targetsTicked"; targets: readonly string[]; ticked: boolean }
  | { type: "accountTicked"; id: number; ticked: boolean }
  | { type: "fieldChanged"; field: TextField; value: string }
  | { type: "blindTicked"; ticked: boolean }
  | { type: "taskCreated" };

export const initialProgramTaskState: ProgramTaskState = {
  program: null,
  detail: null,
  detailError: "",
  accounts: null,
  accountsError: "",
  targets: new Set(),
  accountIDs: new Set(),
  name: "",
  goal: "",
  instructions: "",
  limits: null,
  workers: "",
  timeoutMin: "",
  blind: false,
};

function ticked<T>(set: ReadonlySet<T>, values: readonly T[], on: boolean): ReadonlySet<T> {
  const next = new Set(set);
  for (const value of values) {
    if (on) next.add(value);
    else next.delete(value);
  }
  return next;
}

export function programTaskReducer(state: ProgramTaskState, action: ProgramTaskAction): ProgramTaskState {
  switch (action.type) {
    case "programChosen":
      if (action.program?.paused) return state;
      // What was typed stays; everything read from the previous program goes.
      return {
        ...initialProgramTaskState,
        name: state.name,
        goal: state.goal,
        instructions: state.instructions,
        limits: state.limits,
        workers: state.workers,
        timeoutMin: state.timeoutMin,
        blind: state.blind,
        program: action.program,
      };
    case "detailLoaded":
      return { ...state, detail: action.detail, detailError: "", targets: new Set(action.detail.in_scope) };
    case "detailFailed":
      return { ...state, detailError: action.error };
    case "accountsLoaded":
      return {
        ...state,
        accounts: action.accounts,
        accountsError: "",
        accountIDs: new Set(action.accounts.map((a) => a.id).filter((id) => state.accountIDs.has(id))),
      };
    case "accountsFailed":
      return { ...state, accountsError: action.error };
    case "targetsTicked":
      return { ...state, targets: ticked(state.targets, action.targets, action.ticked) };
    case "accountTicked":
      return { ...state, accountIDs: ticked(state.accountIDs, [action.id], action.ticked) };
    case "fieldChanged":
      return { ...state, [action.field]: action.value };
    case "blindTicked":
      return { ...state, blind: action.ticked };
    case "taskCreated":
      return initialProgramTaskState;
  }
}

// programTaskLimits is the text of the Limits field, one limit per line.
export function programTaskLimits({ limits, detail }: ProgramTaskState): string {
  return limits ?? (detail?.limits ?? []).join("\n");
}

// The largest numbers AutoAR takes too (internal/api/hunt_engine_tasks.go).
export const MAX_WORKERS = 20;
export const MAX_TIMEOUT_MIN = 7 * 24 * 60;

// wholeNumber reads a number field; empty is 0, which leaves the choice to AutoAR.
function wholeNumber(raw: string, min: number, max: number): number | null {
  if (!raw.trim()) return 0;
  const n = Number(raw);
  return Number.isInteger(n) && n >= min && n <= max ? n : null;
}

export type ProgramTaskProblem = "goal" | "scope" | "targets" | "workers" | "timeout";

// programTaskInput builds the request, or names what is missing. An empty target
// list means "every in-scope asset" to AutoAR, so it is sent only when every asset
// is ticked; with none ticked there is nothing to start.
export function programTaskInput(
  state: ProgramTaskState,
): { input: HuntTaskInput; problem?: undefined } | { input?: undefined; problem: ProgramTaskProblem } {
  const { program, detail } = state;
  if (!program || !detail || detail.in_scope.length === 0) return { problem: "scope" };
  if (!state.goal.trim()) return { problem: "goal" };
  const targets = detail.in_scope.filter((asset) => state.targets.has(asset));
  if (targets.length === 0) return { problem: "targets" };
  const workers = wholeNumber(state.workers, 1, MAX_WORKERS);
  if (workers === null) return { problem: "workers" };
  const timeout = wholeNumber(state.timeoutMin, 0, MAX_TIMEOUT_MIN);
  if (timeout === null) return { problem: "timeout" };
  return {
    input: {
      name: state.name.trim(),
      goal: state.goal.trim(),
      platform: program.platform,
      handle: program.handle,
      targets: targets.length === detail.in_scope.length ? [] : targets,
      instructions: state.instructions.trim(),
      limits: programTaskLimits(state)
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean),
      test_account_ids: [...state.accountIDs],
      workers,
      timeout_minutes: timeout,
      blind: state.blind,
    },
  };
}
