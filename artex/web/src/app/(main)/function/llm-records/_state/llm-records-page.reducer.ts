import {
  createPagination,
  isPaginationAction,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import { setSlice } from "@/lib/reducers/slice";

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

/** Inline detail panel for the selected record. */
export type LLMRecordsDetail = {
  /** User's choice of raw HTTP view over the normalized view. */
  rawView: boolean;
};

export type LLMRecordsPageState = {
  filters: LLMRecordsFilters;
  /** Zero-based pages. */
  pagination: Pagination;
  detail: LLMRecordsDetail;
  /** Whether the "delete task conversations" dialog is open. */
  deleteDialogOpen: boolean;
};

export type LLMRecordsPageAction =
  | PaginationAction
  | { type: "sessionChanged"; session: string }
  | { type: "sessionDebounced" }
  | { type: "modelFilterChanged"; model: string }
  | { type: "taskFilterChanged"; task: string }
  | { type: "rawViewToggled" }
  | { type: "deleteDialogOpenChanged"; open: boolean }
  | { type: "taskRecordsDeleted" };

export const initialLLMRecordsPageState: LLMRecordsPageState = {
  filters: { session: "", debouncedSession: "", model: "", task: "" },
  pagination: createPagination(DEFAULT_PAGE_SIZE),
  detail: { rawView: false },
  deleteDialogOpen: false,
};

// Every filter change sends the user back to the first page.
function withFilters(state: LLMRecordsPageState, patch: Partial<LLMRecordsFilters>): LLMRecordsPageState {
  return {
    ...state,
    filters: { ...state.filters, ...patch },
    pagination: toFirstPage(state.pagination),
  };
}

export function llmRecordsPageReducer(state: LLMRecordsPageState, action: LLMRecordsPageAction): LLMRecordsPageState {
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  switch (action.type) {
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
    case "rawViewToggled":
      return { ...state, detail: { ...state.detail, rawView: !state.detail.rawView } };
    case "deleteDialogOpenChanged":
      return { ...state, deleteDialogOpen: action.open };
    case "taskRecordsDeleted":
      // Close the dialog, drop the task filter, and return to the first page.
      return {
        ...state,
        filters: { ...state.filters, task: "" },
        pagination: toFirstPage(state.pagination),
        deleteDialogOpen: false,
      };
  }
}

export type DeleteTaskCheck = {
  task: string;
  session: string;
  debouncedSession: string;
  deleting: boolean;
  listReady: boolean;
  records: { task_id: string }[];
};

export function canDeleteTaskRecords({
  task,
  session,
  debouncedSession,
  deleting,
  listReady,
  records,
}: DeleteTaskCheck) {
  return (
    !!task &&
    session.trim() === debouncedSession &&
    !deleting &&
    listReady &&
    records.length > 0 &&
    records.every((record) => record.task_id === task)
  );
}
