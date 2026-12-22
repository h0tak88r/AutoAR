import {
  createPagination,
  isPaginationAction,
  lastPage,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { LLMRecordDetail, LLMRecordItem, LLMTask } from "@/lib/types";

export const DEFAULT_PAGE_SIZE = 50;

export type LLMRecordsFilters = {
  /** Raw session search box value, updated on every keystroke. */
  session: string;
  /** Trimmed, debounced session actually sent to the API. */
  debouncedSession: string;
  model: string;
  /** Picked task ID: filters the list and is the target of "delete task conversations". */
  task: string;
};

/** Recording on/off toggle (settings.llm_record; default off). */
export type LLMRecordsRecording = {
  enabled: boolean;
  /** Flips once the settings call resolves, so the empty state does not claim "recording is off" too early. */
  known: boolean;
  busy: boolean;
};

/** Inline detail panel for the selected record. */
export type LLMRecordsDetail = {
  selected: LLMRecordItem | null;
  data: LLMRecordDetail | null;
  loading: boolean;
  error: string;
  /** User's choice of raw HTTP view over the normalized view. */
  rawView: boolean;
};

/** User-triggered requests: deleting a task's conversations. */
export type LLMRecordsRequestKey = "deleteTask";

export type LLMRecordsPageState = {
  filters: LLMRecordsFilters;
  /** Zero-based pages. */
  pagination: Pagination;
  list: {
    requestId: number;
    status: "loading" | "ready" | "failed";
    items: LLMRecordItem[];
    total: number;
    error: string;
  };
  /** Refresh the task picker after a deletion, independently of table filters. */
  reloadTick: number;
  /** Tasks that have records, for the task picker. */
  tasks: LLMTask[];
  recording: LLMRecordsRecording;
  detail: LLMRecordsDetail;
  /** Whether the "delete task conversations" dialog is open. */
  deleteDialogOpen: boolean;
  requests: Requests<LLMRecordsRequestKey>;
};

export type LLMRecordsPageAction =
  | PaginationAction
  | RequestAction<LLMRecordsRequestKey>
  | { type: "recordsLoaded"; requestId: number; items: LLMRecordItem[]; total: number }
  | { type: "recordsFailed"; requestId: number; error?: string }
  | { type: "recordsRetried" }
  | { type: "sessionChanged"; session: string }
  | { type: "sessionDebounced" }
  | { type: "modelFilterChanged"; model: string }
  | { type: "taskFilterChanged"; task: string }
  | { type: "tasksLoaded"; tasks: LLMTask[] }
  | { type: "recordingLoaded"; enabled: boolean }
  | { type: "recordingToggleStarted"; on: boolean }
  | { type: "recordingSaved"; enabled: boolean }
  | { type: "recordingSaveFailed"; on: boolean }
  | { type: "recordingToggleFinished" }
  | { type: "recordSelected"; record: LLMRecordItem | null }
  | { type: "detailCleared" }
  | { type: "detailLoadStarted" }
  | { type: "detailLoaded"; detail: LLMRecordDetail }
  | { type: "detailLoadFailed"; error: string }
  | { type: "detailLoadFinished" }
  | { type: "rawViewToggled" }
  | { type: "deleteDialogOpenChanged"; open: boolean }
  | { type: "taskRecordsDeleted" };

export const initialLLMRecordsPageState: LLMRecordsPageState = {
  filters: { session: "", debouncedSession: "", model: "", task: "" },
  pagination: createPagination(DEFAULT_PAGE_SIZE),
  list: { requestId: 0, status: "loading", items: [], total: 0, error: "" },
  reloadTick: 0,
  tasks: [],
  recording: { enabled: false, known: false, busy: false },
  detail: { selected: null, data: null, loading: false, error: "", rawView: false },
  deleteDialogOpen: false,
  requests: createRequests(["deleteTask"]),
};

// Invalidate rows synchronously with a query change, before the next effect runs.
function requestPage(state: LLMRecordsPageState, pagination: Pagination, filters = state.filters): LLMRecordsPageState {
  return {
    ...state,
    filters,
    pagination,
    list: {
      requestId: state.list.requestId + 1,
      status: "loading",
      items: [],
      total: filters === state.filters ? state.list.total : 0,
      error: "",
    },
    deleteDialogOpen: false,
  };
}

function withFilters(state: LLMRecordsPageState, patch: Partial<LLMRecordsFilters>): LLMRecordsPageState {
  return requestPage(state, toFirstPage(state.pagination), { ...state.filters, ...patch });
}

export function canDeleteTaskRecords({ filters, list, requests }: LLMRecordsPageState): boolean {
  return (
    !!filters.task &&
    filters.session.trim() === filters.debouncedSession &&
    !requests.deleteTask.pending &&
    list.status === "ready" &&
    list.items.length > 0 &&
    list.items.every((record) => record.task_id === filters.task)
  );
}

export function llmRecordsPageReducer(state: LLMRecordsPageState, action: LLMRecordsPageAction): LLMRecordsPageState {
  if (isPaginationAction(action)) {
    const pagination = paginationReducer(state.pagination, action);
    return pagination === state.pagination ? state : requestPage(state, pagination);
  }
  if (isRequestAction<LLMRecordsRequestKey>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "recordsLoaded": {
      if (action.requestId !== state.list.requestId) return state;
      const last = lastPage(state.pagination, action.total);
      if (state.pagination.page > last) {
        return requestPage(state, { ...state.pagination, page: last });
      }
      const { requestId, items, total } = action;
      return { ...state, list: { requestId, status: "ready", items, total, error: "" } };
    }
    case "recordsFailed":
      if (action.requestId !== state.list.requestId) return state;
      return {
        ...state,
        list: {
          requestId: state.list.requestId,
          status: "failed",
          items: [],
          total: 0,
          error: action.error ?? "",
        },
      };
    case "recordsRetried":
      return state.list.status === "failed" ? requestPage(state, state.pagination) : state;
    case "sessionChanged":
      return { ...state, filters: { ...state.filters, session: action.session } };
    case "sessionDebounced": {
      const debouncedSession = state.filters.session.trim();
      if (debouncedSession === state.filters.debouncedSession) return state;
      return withFilters(state, { debouncedSession });
    }
    case "modelFilterChanged":
      if (action.model === state.filters.model) return state;
      return withFilters(state, { model: action.model });
    case "taskFilterChanged":
      if (action.task === state.filters.task) return state;
      return withFilters(state, { task: action.task });
    case "tasksLoaded":
      return { ...state, tasks: action.tasks };
    case "recordingLoaded":
      // Ignore a late initial read if the operator already toggled or settings were already settled.
      if (state.recording.known || state.recording.busy) return state;
      return { ...state, recording: { ...state.recording, enabled: action.enabled, known: true } };
    case "recordingToggleStarted":
      // Optimistic: show the new value while the request is in flight.
      return { ...state, recording: { ...state.recording, enabled: action.on, known: true, busy: true } };
    case "recordingSaved":
      return { ...state, recording: { ...state.recording, enabled: action.enabled, known: true } };
    case "recordingSaveFailed":
      return { ...state, recording: { ...state.recording, enabled: !action.on } };
    case "recordingToggleFinished":
      return { ...state, recording: { ...state.recording, busy: false } };
    case "recordSelected":
      if (action.record === state.detail.selected) return state;
      return { ...state, detail: { ...state.detail, selected: action.record } };
    case "detailCleared":
      return { ...state, detail: { ...state.detail, data: null, error: "" } };
    case "detailLoadStarted":
      return { ...state, detail: { ...state.detail, data: null, loading: true, error: "" } };
    case "detailLoaded":
      return { ...state, detail: { ...state.detail, data: action.detail, error: "" } };
    case "detailLoadFailed":
      return { ...state, detail: { ...state.detail, data: null, loading: false, error: action.error } };
    case "detailLoadFinished":
      return { ...state, detail: { ...state.detail, loading: false } };
    case "rawViewToggled":
      return { ...state, detail: { ...state.detail, rawView: !state.detail.rawView } };
    case "deleteDialogOpenChanged":
      return { ...state, deleteDialogOpen: action.open };
    case "taskRecordsDeleted":
      // Close the dialog, drop the selection and task filter, and refetch from the first page.
      return {
        ...withFilters(state, { task: "" }),
        reloadTick: state.reloadTick + 1,
        detail: { ...state.detail, selected: null, data: null, error: "" },
      };
  }
}
