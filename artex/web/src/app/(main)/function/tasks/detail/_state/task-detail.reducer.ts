import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { InterceptPendingSummary, LLMProfile, Task } from "@/lib/types";

export type TaskDetailTask = {
  /** Null until the first successful load. */
  task: Task | null;
  /** Engine pause state; updated by polling and optimistically by the pause/resume button. */
  paused: boolean;
  /** True once the first load settled (success or failure). */
  loaded: boolean;
};

/** Requests in flight, used to disable their buttons. */
type TaskDetailRequest = "archive" | "resumePlanning";

export type TaskDetailState = {
  detail: TaskDetailTask;
  /** Pending intercept approvals for the tab badge (total) and the sessions list (per agent). */
  pendingSummary: InterceptPendingSummary;
  profiles: LLMProfile[];
  requests: Requests<TaskDetailRequest>;
};

export type TaskDetailAction =
  | RequestAction<TaskDetailRequest>
  | { type: "detailChanged"; patch: Partial<TaskDetailTask> }
  | { type: "pendingSummaryLoaded"; summary: InterceptPendingSummary }
  | { type: "profilesLoaded"; profiles: LLMProfile[] };

export const initialTaskDetailState: TaskDetailState = {
  detail: { task: null, paused: false, loaded: false },
  pendingSummary: { total: 0, agents: [] },
  profiles: [],
  requests: createRequests(["archive", "resumePlanning"]),
};

export function taskDetailReducer(state: TaskDetailState, action: TaskDetailAction): TaskDetailState {
  if (isRequestAction<TaskDetailRequest>(action))
    return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "detailChanged":
      return setSlice(state, "detail", mergePatch(state.detail, action.patch));
    case "pendingSummaryLoaded":
      return { ...state, pendingSummary: action.summary };
    case "profilesLoaded":
      return { ...state, profiles: action.profiles };
  }
}
