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
import type {
  Finding,
  FindingReportState,
  FindingStats,
  FindingStatus,
  Severity,
  VerificationStatus,
} from "@/lib/types";

import type { FindingEdit } from "../_components/findings-table";

// List views: flat = one big cross-task table (default); grouped = collapsible groups by task;
// asset = left asset tree + the findings under that subtree on the right.
export type FindingView = "flat" | "grouped" | "asset";

export const FINDING_VIEWS: FindingView[] = ["flat", "grouped", "asset"];

// In the grouped view, every expanded task group carries its own pagination state, independent of the others.
export interface GroupPage {
  page: number;
  pageSize: number;
}

export const DEFAULT_GROUP_PAGE: GroupPage = { page: 1, pageSize: 10 };

export const EMPTY_STATS: FindingStats = {
  total: 0,
  pending: 0,
  submitted: 0,
  accepted: 0,
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  vulnclasses: [],
  tasks: [],
};

export type FindingSort = "severity" | "time";
export type ExportScope = "filtered" | "all" | "selected";
export type ExportFormat = "md-single" | "md-zip" | "csv" | "json";

/** Finding filters shared by every view. */
export type FindingsFilters = {
  severity: "all" | Severity;
  status: "all" | FindingStatus;
  reportState: "all" | FindingReportState;
  verificationStatus: "all" | VerificationStatus;
  vulnclass: string;
  task: string;
  sort: FindingSort;
  /** Raw search box value, updated on every keystroke. */
  search: string;
  /** Trimmed, debounced search actually sent to the API. */
  query: string;
};

/** Filters persisted to localStorage (everything except the search box). */
export type FindingListPreferences = Omit<FindingsFilters, "search" | "query">;

export type AssetViewState = {
  /** Selected asset node key; null = all assets. */
  scope: string | null;
};

export type GroupedViewState = {
  expanded: Set<string>;
  pages: Record<string, GroupPage>;
};

/** Export dialog: scope (current filter / all / selected) × format (single md / per-finding md zip / csv / json). */
export type ExportDialogState = {
  open: boolean;
  scope: ExportScope;
  format: ExportFormat;
};

export type DeepenDialogState = {
  finding: Finding | null;
  description: string;
};

export type RetestState = {
  /** Finding shown in the retest dialog. */
  finding: Finding | null;
};

/** The single expanded row and its inline edit buffer (name/category/severity). */
export type ExpandedRowState = {
  /** The expanded row's findingRowKey; null = all collapsed. */
  key: string | null;
  findingId: string | null;
  edit: FindingEdit | null;
};

export type FindingsPageState = {
  view: FindingView;
  /** False until saved list preferences have been read from localStorage. */
  preferencesHydrated: boolean;
  filters: FindingsFilters;
  /** The active company the views were last reset for; undefined = all companies. */
  company: string | undefined;
  /** The flat (and asset) view's pager; one-based pages. */
  pagination: Pagination;
  asset: AssetViewState;
  grouped: GroupedViewState;
  /** The grouped view's pager over task groups; one-based pages. */
  groupPagination: Pagination;
  /** Export selection: tracked by finding_id (the standalone table's id), preserved across pages. */
  selection: Set<string>;
  exportDialog: ExportDialogState;
  deepen: DeepenDialogState;
  retest: RetestState;
  expandedRow: ExpandedRowState;
};

export type FindingEditUpdate = FindingEdit | null | ((current: FindingEdit | null) => FindingEdit | null);

export type FindingsPageAction =
  | PaginationAction
  | SelectionAction<string>
  /** A `pagination/*` action for the grouped view's pager. */
  | { type: "groupPagination"; action: PaginationAction }
  | { type: "viewChanged"; view: FindingView }
  | { type: "preferencesRestored"; view?: FindingView; filters: Partial<FindingListPreferences> }
  | { type: "filterChanged"; patch: Partial<FindingsFilters> }
  | { type: "searchDebounced" }
  | { type: "companyChanged"; company: string | undefined }
  | { type: "assetScopeSelected"; scope: string | null }
  | { type: "groupToggled"; key: string; open: boolean }
  | { type: "groupPageChanged"; key: string; page: number; pageSize: number }
  | { type: "findingDeleted"; findingId: string; rowKey: string }
  | { type: "selectionToggled"; ids: string[]; checked: boolean }
  | { type: "exportOpened" }
  | { type: "exportDialogChanged"; patch: Partial<ExportDialogState> }
  | { type: "deepenOpened"; finding: Finding }
  | { type: "deepenClosed" }
  | { type: "deepenDescriptionChanged"; description: string }
  | { type: "retestTargetChanged"; finding: Finding | null }
  | { type: "rowExpanded"; key: string; findingId: string | null; edit: FindingEdit }
  | { type: "rowCollapsed" }
  | { type: "editChanged"; edit: FindingEditUpdate };

export function createInitialFindingsPageState(): FindingsPageState {
  return {
    view: "flat",
    preferencesHydrated: false,
    company: undefined,
    filters: {
      severity: "all",
      status: "all",
      reportState: "all",
      verificationStatus: "all",
      vulnclass: "all",
      task: "all",
      sort: "severity",
      search: "",
      query: "",
    },
    pagination: createPagination(20, 1),
    asset: { scope: null },
    grouped: { expanded: new Set(), pages: {} },
    groupPagination: createPagination(10, 1),
    selection: new Set(),
    exportDialog: { open: false, scope: "filtered", format: "md-single" },
    deepen: { finding: null, description: "" },
    retest: { finding: null },
    expandedRow: { key: null, findingId: null, edit: null },
  };
}

/** Filters that change the result set; the raw search box is not one of them until it is debounced into `query`. */
const RESULT_FILTERS: (keyof FindingsFilters)[] = [
  "severity",
  "status",
  "reportState",
  "verificationStatus",
  "vulnclass",
  "task",
  "sort",
  "query",
];

/**
 * A different result set: every view goes back to its first page and drops its expansion, in the
 * same update as the change, so no request for the old page goes out with the new filters. The selected asset
 * node may not exist in the new tree, so it falls back to "All assets".
 */
function resetViews(state: FindingsPageState): FindingsPageState {
  return {
    ...state,
    pagination: toFirstPage(state.pagination),
    asset: { scope: null },
    grouped: { expanded: new Set(), pages: {} },
    groupPagination: toFirstPage(state.groupPagination),
    selection: selectionReducer(state.selection, { type: "selection/cleared" }),
    expandedRow: { ...state.expandedRow, key: null },
  };
}

function withFilters(state: FindingsPageState, patch: Partial<FindingsFilters>): FindingsPageState {
  const keys = Object.keys(patch) as (keyof FindingsFilters)[];
  if (keys.every((key) => patch[key] === undefined || patch[key] === state.filters[key])) return state;
  const filters = { ...state.filters, ...patch };
  const next = { ...state, filters };
  return RESULT_FILTERS.some((key) => filters[key] !== state.filters[key]) ? resetViews(next) : next;
}

export function findingsPageReducer(state: FindingsPageState, action: FindingsPageAction): FindingsPageState {
  if (isPaginationAction(action)) return setSlice(state, "pagination", paginationReducer(state.pagination, action));
  if (isSelectionAction<string>(action)) return setSlice(state, "selection", selectionReducer(state.selection, action));
  switch (action.type) {
    case "groupPagination":
      return setSlice(state, "groupPagination", paginationReducer(state.groupPagination, action.action));
    case "viewChanged":
      if (action.view === state.view) return state;
      return { ...state, view: action.view };
    case "preferencesRestored": {
      const restored = withFilters(state, action.filters);
      return { ...restored, view: action.view ?? restored.view, preferencesHydrated: true };
    }
    case "filterChanged":
      return withFilters(state, action.patch);
    case "searchDebounced":
      return withFilters(state, { query: state.filters.search.trim() });
    case "companyChanged":
      if (action.company === state.company) return state;
      return resetViews({
        ...state,
        company: action.company,
        selection: selectionReducer(state.selection, { type: "selection/cleared" }),
      });
    case "assetScopeSelected":
      // A different asset node is a different result set: back to page one in the same update.
      if (action.scope === state.asset.scope) return state;
      return {
        ...state,
        asset: { ...state.asset, scope: action.scope },
        pagination: toFirstPage(state.pagination),
        selection: selectionReducer(state.selection, { type: "selection/cleared" }),
      };
    case "groupToggled": {
      const expanded = new Set(state.grouped.expanded);
      if (action.open) expanded.add(action.key);
      else expanded.delete(action.key);
      return { ...state, grouped: { ...state.grouped, expanded } };
    }
    case "groupPageChanged":
      return {
        ...state,
        grouped: {
          ...state.grouped,
          pages: { ...state.grouped.pages, [action.key]: { page: action.page, pageSize: action.pageSize } },
        },
      };
    case "findingDeleted":
      return {
        ...state,
        selection: selectionReducer(state.selection, {
          type: "selection/set",
          ids: [...state.selection].filter((id) => id !== action.findingId),
        }),
        expandedRow: state.expandedRow.key === action.rowKey ? { ...state.expandedRow, key: null } : state.expandedRow,
      };
    // Checks or unchecks the given ids (one row or a whole page). Not `selection/toggled`: that flips a single id,
    // while the table passes the checkbox's target state.
    case "selectionToggled":
      return setSlice(
        state,
        "selection",
        selectionReducer(state.selection, { type: "selection/changed", ids: action.ids, selected: action.checked }),
      );
    // Default the scope to "Selected" if any rows are checked, else "Current filter".
    case "exportOpened":
      return {
        ...state,
        exportDialog: {
          ...state.exportDialog,
          open: true,
          scope: state.selection.size > 0 ? "selected" : "filtered",
        },
      };
    case "exportDialogChanged":
      return setSlice(state, "exportDialog", mergePatch(state.exportDialog, action.patch));
    case "deepenOpened":
      return { ...state, deepen: { ...state.deepen, finding: action.finding, description: "" } };
    case "deepenClosed":
      return { ...state, deepen: { ...state.deepen, finding: null, description: "" } };
    case "deepenDescriptionChanged":
      return { ...state, deepen: { ...state.deepen, description: action.description } };
    case "retestTargetChanged":
      return { ...state, retest: { ...state.retest, finding: action.finding } };
    case "rowExpanded":
      return { ...state, expandedRow: { key: action.key, findingId: action.findingId, edit: action.edit } };
    case "rowCollapsed":
      return { ...state, expandedRow: { ...state.expandedRow, key: null, edit: null } };
    case "editChanged": {
      const edit = typeof action.edit === "function" ? action.edit(state.expandedRow.edit) : action.edit;
      if (edit === state.expandedRow.edit) return state;
      return { ...state, expandedRow: { ...state.expandedRow, edit } };
    }
  }
}
