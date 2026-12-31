import type {
  HuntInbox,
  HuntProgramDetail,
  HuntProgramRef,
  HuntScheduleBody,
  HuntTaskInput,
  HuntTestAccount,
} from "@/lib/types";

// What a program adds to the New hunt form. Its scope comes from AutoAR, so the form
// only narrows it.
export type ProgramTaskState = {
  program: HuntProgramRef | null;
  detail: HuntProgramDetail | null;
  detailError: string;
  /** null until they are loaded. */
  accounts: HuntTestAccount[] | null;
  accountsError: string;
  /** Ticked in-scope assets; all of them at first. */
  targets: ReadonlySet<string>;
  /** The hunt covers the ticked assets alone, when some are not ticked. */
  targetsOnly: boolean;
  accountIDs: ReadonlySet<number>;
  instructions: string;
  /** null until somebody edits them: the standard ones from AutoAR. */
  limits: string | null;
  workers: string;
  /** The agents are not told what AutoAR already found. */
  blind: boolean;
  /** What the hunt can sign up with, or what is missing: null when that cannot be read, undefined until it is known. */
  inbox: HuntInbox | null | undefined;
  /** The hunt may sign up with it. */
  signups: boolean;
  /** The researcher address chosen for that; empty = the first. */
  signupAddress: string;
  /** The scheduled hunt that is edited: what it names is ticked, not everything. */
  saved: HuntScheduleBody | null;
};

type TextField = "instructions" | "limits" | "workers";

export type ProgramTaskAction =
  | { type: "programChosen"; program: HuntProgramRef | null }
  | { type: "detailLoaded"; detail: HuntProgramDetail }
  | { type: "detailFailed"; error: string }
  | { type: "accountsLoaded"; accounts: HuntTestAccount[] }
  | { type: "accountsFailed"; error: string }
  | { type: "accountsImported"; program: HuntProgramRef; accounts: HuntTestAccount[]; ids: readonly number[] }
  | { type: "targetsTicked"; targets: readonly string[]; ticked: boolean }
  | { type: "targetsOnlyTicked"; ticked: boolean }
  | { type: "accountTicked"; id: number; ticked: boolean }
  | { type: "fieldChanged"; field: TextField; value: string }
  | { type: "blindTicked"; ticked: boolean }
  | { type: "inboxLoaded"; inbox: HuntInbox | null }
  | { type: "signupsTicked"; ticked: boolean }
  | { type: "signupAddressChosen"; address: string }
  | { type: "restored"; program: HuntProgramRef; input: HuntScheduleBody }
  | { type: "taskCreated" };

export const initialProgramTaskState: ProgramTaskState = {
  program: null,
  detail: null,
  detailError: "",
  accounts: null,
  accountsError: "",
  targets: new Set(),
  targetsOnly: true,
  accountIDs: new Set(),
  instructions: "",
  limits: null,
  workers: "",
  blind: false,
  inbox: undefined,
  signups: false,
  signupAddress: "",
  saved: null,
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
    case "programChosen": {
      const { program } = action;
      // The same program again, for example from a template: what was unticked stays so.
      if (program && program.platform === state.program?.platform && program.handle === state.program.handle) {
        return state;
      }
      // What was typed stays; everything read from the previous program goes.
      return {
        ...initialProgramTaskState,
        instructions: state.instructions,
        limits: state.limits,
        workers: state.workers,
        blind: state.blind,
        program,
      };
    }
    case "restored": {
      const { program, input } = action;
      return {
        ...initialProgramTaskState,
        program,
        instructions: input.instructions,
        limits: input.limits && input.limits.join("\n"),
        workers: input.workers ? String(input.workers) : "",
        blind: input.blind,
        targetsOnly: input.targets_only ?? true,
        signups: input.signups,
        signupAddress: input.signup_address ?? "",
        accountIDs: new Set(input.test_account_ids),
        saved: input,
      };
    }
    case "detailLoaded": {
      const saved = state.saved?.targets ?? [];
      return {
        ...state,
        detail: action.detail,
        detailError: "",
        targets: new Set(saved.length > 0 ? saved : action.detail.in_scope),
      };
    }
    case "detailFailed":
      return { ...state, detailError: action.error };
    case "accountsLoaded":
      return {
        ...state,
        accounts: action.accounts,
        accountsError: "",
        // First those that the hunt can start signed in as, then what the person chose.
        accountIDs: new Set(
          action.accounts
            .filter((a) => (state.accounts || state.saved?.test_account_ids ? state.accountIDs.has(a.id) : a.sign_in))
            .map((a) => a.id),
        ),
      };
    case "accountsFailed":
      return { ...state, accountsError: action.error };
    case "accountsImported": {
      const { program, accounts, ids } = action;
      if (program !== state.program) return state; // another one was chosen meanwhile
      const on = ticked(state.accountIDs, ids, true);
      return {
        ...state,
        accounts,
        accountsError: "",
        accountIDs: new Set(accounts.filter((a) => on.has(a.id)).map((a) => a.id)),
      };
    }
    case "targetsTicked":
      return { ...state, targets: ticked(state.targets, action.targets, action.ticked) };
    case "targetsOnlyTicked":
      return { ...state, targetsOnly: action.ticked };
    case "accountTicked":
      return { ...state, accountIDs: ticked(state.accountIDs, [action.id], action.ticked) };
    case "fieldChanged":
      return { ...state, [action.field]: action.value };
    case "blindTicked":
      return { ...state, blind: action.ticked };
    case "inboxLoaded":
      return {
        ...state,
        inbox: action.inbox,
        signups: action.inbox !== null && !action.inbox.missing?.length && state.signups,
        signupAddress: action.inbox?.addresses?.includes(state.signupAddress) ? state.signupAddress : "",
      };
    case "signupsTicked":
      return { ...state, signups: action.ticked };
    case "signupAddressChosen":
      return { ...state, signupAddress: action.address };
    case "taskCreated":
      return initialProgramTaskState;
  }
}

// programTaskLimits is the text of the Limits field, one limit per line.
export function programTaskLimits({ limits, detail }: ProgramTaskState): string {
  return limits ?? (detail?.limits ?? []).join("\n");
}

// The largest number AutoAR takes too (internal/api/hunt_engine_tasks.go).
export const MAX_WORKERS = 20;

export type ProgramTaskProblem = "scope" | "targets" | "workers";

// programTaskInput builds the program's part of the request, or names what is missing;
// without a program there is neither. An empty target list means "every in-scope asset"
// to AutoAR, so it is sent only when every asset is ticked; with none ticked there is
// nothing to start.
export function programTaskInput(state: ProgramTaskState): { input?: HuntTaskInput; problem?: ProgramTaskProblem } {
  const { program, detail } = state;
  if (!program) return {};
  if (!detail || detail.in_scope.length === 0) return { problem: "scope" };
  const targets = detail.in_scope.filter((asset) => state.targets.has(asset));
  if (targets.length === 0) return { problem: "targets" };
  const all = targets.length === detail.in_scope.length;
  // Empty is 0, which leaves the choice to AutoAR.
  const workers = Number(state.workers);
  if (state.workers.trim() && !(Number.isInteger(workers) && workers >= 1 && workers <= MAX_WORKERS)) {
    return { problem: "workers" };
  }
  return {
    input: {
      platform: program.platform,
      handle: program.handle,
      targets: all ? [] : targets,
      ...(!all && { targets_only: state.targetsOnly }),
      instructions: state.instructions.trim(),
      limits: programTaskLimits(state)
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean),
      test_account_ids: [...state.accountIDs],
      workers,
      blind: state.blind,
      signups: state.signups,
      ...(state.signups && state.signupAddress && { signup_address: state.signupAddress }),
    },
  };
}
