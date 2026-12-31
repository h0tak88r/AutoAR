import {
  createPagination,
  isPaginationAction,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import { setSlice } from "@/lib/reducers/slice";
import type { Finding } from "@/lib/types";

export const PAGE_SIZE = 20;

export type LinkTrafficState = {
  query: string;
  /** 1-based, as the findings API expects. */
  pagination: Pagination;
  selected: Finding | null;
};

export type LinkTrafficAction =
  | PaginationAction
  | { type: "queryChanged"; query: string }
  | { type: "findingSelected"; finding: Finding };

export const initialLinkTrafficState: LinkTrafficState = {
  query: "",
  pagination: createPagination(PAGE_SIZE, 1),
  selected: null,
};

export function linkTrafficReducer(state: LinkTrafficState, action: LinkTrafficAction): LinkTrafficState {
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  switch (action.type) {
    case "queryChanged": {
      // A query edit returns to the first page.
      const pagination = toFirstPage(state.pagination);
      if (action.query === state.query && pagination === state.pagination) return state;
      return { ...state, query: action.query, pagination };
    }
    case "findingSelected":
      return setSlice(state, "selected", action.finding);
  }
}
