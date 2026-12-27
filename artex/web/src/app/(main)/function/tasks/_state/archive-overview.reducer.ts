import type { TaskArchive } from "@/lib/types";

export type ArchiveOperation = "restore" | "delete";

type ArchiveOverviewState = {
  archive: TaskArchive | null;
  error: string | null;
  missing: boolean;
  pending: ArchiveOperation | null;
  request: number;
};

type ArchiveOverviewAction =
  | { type: "requestStarted"; request: number }
  | { type: "requestLoaded"; request: number; archive: TaskArchive }
  | { type: "requestFailed"; request: number; error: string; missing: boolean }
  | { type: "operationStarted"; request: number; operation: ArchiveOperation }
  | { type: "operationFinished"; archive?: TaskArchive };

export const initialArchiveOverviewState: ArchiveOverviewState = {
  archive: null,
  error: null,
  missing: false,
  pending: null,
  request: 0,
};

export function archiveDeleteControls(state: ArchiveOverviewState) {
  const eligible = state.archive?.state === "ready" || state.archive?.state === "delete_failed";
  return {
    visible: eligible,
    disabled: !eligible || state.error !== null || state.pending !== null,
  };
}

export function archiveOverviewReducer(
  state: ArchiveOverviewState,
  action: ArchiveOverviewAction,
): ArchiveOverviewState {
  switch (action.type) {
    case "requestStarted":
      return { ...state, request: action.request };
    case "requestLoaded":
      if (action.request !== state.request || state.pending) return state;
      return { ...state, archive: action.archive, error: null, missing: false };
    case "requestFailed":
      if (action.request !== state.request || state.pending) return state;
      return {
        ...state,
        archive: action.missing ? null : state.archive,
        error: action.missing ? null : action.error,
        missing: action.missing,
      };
    case "operationStarted":
      // Supersede any detail read that began before the queue request.
      return { ...state, pending: action.operation, request: action.request };
    case "operationFinished":
      return action.archive
        ? { ...state, pending: null, archive: action.archive, error: null, missing: false }
        : { ...state, pending: null };
  }
}
