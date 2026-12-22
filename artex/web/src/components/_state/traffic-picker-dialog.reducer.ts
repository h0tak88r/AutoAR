import {
  createPagination,
  isPaginationAction,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import { selectionReducer } from "@/lib/reducers/selection";
import { mergePatch, setSlice } from "@/lib/reducers/slice";

export const PAGE_SIZE = 25;

export type TrafficPickerFilters = {
  host: string;
  /** "all" or an HTTP method. */
  method: string;
  query: string;
};

export type TrafficPickerState = {
  filters: TrafficPickerFilters;
  pagination: Pagination;
  /** Traffic IDs checked for binding; kept across pages. */
  selected: Set<string>;
  preview: string | null;
};

export type TrafficPickerAction =
  | PaginationAction
  | { type: "filtersChanged"; patch: Partial<TrafficPickerFilters> }
  | { type: "selectionChanged"; ids: string[]; checked: boolean }
  | { type: "previewChanged"; id: string | null };

/** Built per mount so every dialog gets its own selection Set. */
export function createTrafficPickerState(): TrafficPickerState {
  return {
    filters: { host: "", method: "all", query: "" },
    pagination: createPagination(PAGE_SIZE),
    selected: new Set(),
    preview: null,
  };
}

export function trafficPickerReducer(state: TrafficPickerState, action: TrafficPickerAction): TrafficPickerState {
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  switch (action.type) {
    case "filtersChanged": {
      const filters = mergePatch(state.filters, action.patch);
      // Any filter edit returns to the first page.
      const pagination = toFirstPage(state.pagination);
      if (filters === state.filters && pagination === state.pagination) return state;
      return { ...state, filters, pagination };
    }
    case "selectionChanged": {
      const next = new Set(state.selected);
      for (const id of action.ids) {
        if (action.checked) next.add(id);
        else next.delete(id);
      }
      return setSlice(state, "selected", selectionReducer(state.selected, { type: "selection/set", ids: next }));
    }
    case "previewChanged":
      return setSlice(state, "preview", action.id);
  }
}
