import {
  createPagination,
  isPaginationAction,
  lastPage,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import { setSlice } from "@/lib/reducers/slice";

export const PAGE_SIZE = 50;

export type DeliveryFilters = {
  /** undefined = all channels. */
  channelID: number | undefined;
  /** Delivery state; undefined = all states. */
  state: string | undefined;
};

export type DeliveryListState = {
  filters: DeliveryFilters;
  /** 1-based, fixed size. */
  pagination: Pagination;
};

export type DeliveryListAction =
  | PaginationAction
  | { type: "filtersChanged"; patch: Partial<DeliveryFilters> }
  | { type: "pageStepped"; delta: number }
  | { type: "pageClamped"; total: number };

export const initialDeliveryListState: DeliveryListState = {
  filters: { channelID: undefined, state: undefined },
  pagination: createPagination(PAGE_SIZE, 1),
};

export function deliveryListReducer(state: DeliveryListState, action: DeliveryListAction): DeliveryListState {
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  switch (action.type) {
    case "filtersChanged": {
      const filters = { ...state.filters, ...action.patch };
      const same = filters.channelID === state.filters.channelID && filters.state === state.filters.state;
      // Every filter change returns to the first page (picking the current value again does too).
      const pagination = toFirstPage(state.pagination);
      if (same && pagination === state.pagination) return state;
      return { ...state, filters: same ? state.filters : filters, pagination };
    }
    case "pageClamped": {
      const last = lastPage(state.pagination, action.total);
      if (state.pagination.page <= last) return state;
      return setSlice(
        state,
        "pagination",
        paginationReducer(state.pagination, { type: "pagination/pageChanged", page: last }),
      );
    }
    case "pageStepped": {
      const page = state.pagination.page + action.delta;
      return setSlice(
        state,
        "pagination",
        paginationReducer(state.pagination, { type: "pagination/pageChanged", page }),
      );
    }
  }
}
