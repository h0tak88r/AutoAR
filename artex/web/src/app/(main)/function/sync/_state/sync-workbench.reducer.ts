import {
  createPagination,
  isPaginationAction,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import { isSelectionAction, type SelectionAction, selectionReducer } from "@/lib/reducers/selection";
import { setSlice } from "@/lib/reducers/slice";

export type Dimension = "project" | "task";

/** The upstream list endpoints take a fixed page size of 50. */
export const SYNC_PAGE_SIZE = 50;

/** What the list shows: dimension and search text. */
export type SyncBrowse = {
  dimension: Dimension;
  search: string;
};

/** Options sent with the sync request. */
export type SyncOptions = {
  assetTypes: Record<string, boolean>;
  createCompany: boolean;
};

export type SyncWorkbenchState = {
  browse: SyncBrowse;
  /** One-based pages. */
  pagination: Pagination;
  /** Selected project IDs or task names. */
  selection: Set<string>;
  options: SyncOptions;
};

export type SyncWorkbenchAction =
  | PaginationAction
  | SelectionAction<string>
  | { type: "dimensionChanged"; dimension: Dimension }
  | { type: "searchChanged"; search: string }
  | { type: "searchSubmitted" }
  /** Previous / next relative to the current page (the slice keeps it at or above page 1). */
  | { type: "pageStepped"; delta: number }
  | { type: "allRowsToggled"; ids: string[] }
  | { type: "assetTypeToggled"; key: string; checked: boolean }
  | { type: "createCompanyChanged"; checked: boolean };

export const initialSyncWorkbenchState: SyncWorkbenchState = {
  browse: { dimension: "project", search: "" },
  pagination: createPagination(SYNC_PAGE_SIZE, 1),
  selection: new Set(),
  options: { assetTypes: { subdomain: true, service: true, app: true }, createCompany: true },
};

const cleared = (selection: Set<string>) => selectionReducer(selection, { type: "selection/cleared" });

export function syncWorkbenchReducer(state: SyncWorkbenchState, action: SyncWorkbenchAction): SyncWorkbenchState {
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  if (isSelectionAction<string>(action)) return setSlice(state, "selection", selectionReducer(state.selection, action));
  switch (action.type) {
    case "dimensionChanged":
      return {
        ...state,
        browse: { ...state.browse, dimension: action.dimension },
        pagination: toFirstPage(state.pagination),
        selection: cleared(state.selection),
      };
    case "searchChanged":
      return { ...state, browse: { ...state.browse, search: action.search }, selection: cleared(state.selection) };
    case "searchSubmitted":
      return { ...state, pagination: toFirstPage(state.pagination), selection: cleared(state.selection) };
    case "pageStepped":
      return {
        ...state,
        pagination: paginationReducer(state.pagination, {
          type: "pagination/pageChanged",
          page: state.pagination.page + action.delta,
        }),
        selection: cleared(state.selection),
      };
    case "allRowsToggled": {
      // Every visible row checked → clear; otherwise check exactly this
      // page's rows. Membership, not count: homonymous rows share one ID
      // (so the selection can be smaller than the row count while all rows
      // are checked), and a refreshed list can have the same length as a
      // stale selection without sharing any members.
      const allSelected = action.ids.length > 0 && action.ids.every((id) => state.selection.has(id));
      const next: SelectionAction<string> = allSelected
        ? { type: "selection/cleared" }
        : { type: "selection/set", ids: action.ids };
      return setSlice(state, "selection", selectionReducer(state.selection, next));
    }
    case "assetTypeToggled":
      return {
        ...state,
        options: { ...state.options, assetTypes: { ...state.options.assetTypes, [action.key]: action.checked } },
      };
    case "createCompanyChanged":
      return { ...state, options: { ...state.options, createCompany: action.checked } };
  }
}
