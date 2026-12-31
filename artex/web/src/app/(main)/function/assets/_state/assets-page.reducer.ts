import {
  createPagination,
  isPaginationAction,
  type Pagination,
  type PaginationAction,
  paginationReducer,
  toFirstPage,
} from "@/lib/reducers/pagination";
import { isSelectionAction, type SelectionAction, selectionReducer } from "@/lib/reducers/selection";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { Company } from "@/lib/types";

export const DEFAULT_PAGE_SIZE = 50;

/** A new value, or an updater applied to the current one (the shape of a React state setter argument). */
export type NumberUpdate = number | ((prev: number) => number);

export type AssetsFilters = {
  /** Active tab: "company" or an asset type. */
  tab: string;
  /** DSL search text for the active data tab. */
  query: string;
};

export type AssetsDeleteDialog = {
  ids: number[];
  open: boolean;
};

export type CompanyDeleteDialog = {
  target: Company | null;
  /** Also delete the company's assets. */
  deleteAssets: boolean;
};

export type AssetsPageState = {
  filters: AssetsFilters;
  /** Zero-based pages. */
  pagination: Pagination;
  /** Selected asset IDs. */
  selection: Set<number>;
  assetDelete: AssetsDeleteDialog;
  companyDelete: CompanyDeleteDialog;
};

export type AssetsPageAction =
  | PaginationAction
  | SelectionAction<number>
  | { type: "tabChanged"; tab: string }
  | { type: "companyChanged" }
  | { type: "queryChanged"; query: string }
  | { type: "pageSizeChanged"; size: NumberUpdate }
  | { type: "pageChanged"; page: NumberUpdate }
  | { type: "pageRowsToggled"; ids: number[] }
  | { type: "assetDeleteChanged"; patch: Partial<AssetsDeleteDialog> }
  | { type: "companyDeleteRequested"; company: Company }
  | { type: "companyDeleteDismissed" }
  | { type: "companyDeleteAssetsChanged"; deleteAssets: boolean };

export const initialAssetsPageState: AssetsPageState = {
  filters: { tab: "company", query: "" },
  pagination: createPagination(DEFAULT_PAGE_SIZE),
  selection: new Set(),
  assetDelete: { ids: [], open: false },
  companyDelete: { target: null, deleteAssets: false },
};

function resolve(update: NumberUpdate, prev: number): number {
  return typeof update === "function" ? update(prev) : update;
}

function withPagination(state: AssetsPageState, action: PaginationAction): AssetsPageState {
  return setSlice(state, "pagination", paginationReducer(state.pagination, action));
}

function withSelection(state: AssetsPageState, action: SelectionAction<number>): AssetsPageState {
  return setSlice(state, "selection", selectionReducer(state.selection, action));
}

export function assetsPageReducer(state: AssetsPageState, action: AssetsPageAction): AssetsPageState {
  if (isPaginationAction(action)) return withPagination(state, action);
  if (isSelectionAction<number>(action)) return withSelection(state, action);
  switch (action.type) {
    case "tabChanged":
      if (action.tab === state.filters.tab) return state;
      // Switching tabs resets the query, page and selection.
      return {
        ...state,
        filters: { tab: action.tab, query: "" },
        pagination: toFirstPage(state.pagination),
        selection: selectionReducer(state.selection, { type: "selection/cleared" }),
      };
    case "companyChanged":
      return {
        ...state,
        pagination: toFirstPage(state.pagination),
        selection: selectionReducer(state.selection, { type: "selection/cleared" }),
        assetDelete: initialAssetsPageState.assetDelete,
        companyDelete: initialAssetsPageState.companyDelete,
      };
    case "queryChanged":
      if (action.query === state.filters.query) return state;
      return {
        ...state,
        filters: { ...state.filters, query: action.query },
        pagination: toFirstPage(state.pagination),
      };
    // Children call these with values or React-style updaters; resolve against the current value, then let the
    // pagination slice apply it.
    case "pageSizeChanged":
      return withPagination(state, {
        type: "pagination/sizeChanged",
        size: resolve(action.size, state.pagination.size),
      });
    case "pageChanged":
      return withPagination(state, {
        type: "pagination/pageChanged",
        page: resolve(action.page, state.pagination.page),
      });
    case "pageRowsToggled": {
      // Select the whole page, or deselect it when every row on it is already selected.
      const allSelected = action.ids.every((id) => state.selection.has(id));
      return setSlice(
        state,
        "selection",
        selectionReducer(state.selection, { type: "selection/changed", ids: action.ids, selected: !allSelected }),
      );
    }
    case "assetDeleteChanged":
      return setSlice(state, "assetDelete", mergePatch(state.assetDelete, action.patch));
    case "companyDeleteRequested":
      return { ...state, companyDelete: { ...state.companyDelete, target: action.company, deleteAssets: false } };
    case "companyDeleteDismissed":
      return { ...state, companyDelete: { ...state.companyDelete, target: null, deleteAssets: false } };
    case "companyDeleteAssetsChanged":
      return { ...state, companyDelete: { ...state.companyDelete, deleteAssets: action.deleteAssets } };
  }
}
