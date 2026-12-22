import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { LogLine } from "@/lib/types";

/** Live tail keeps the newest lines only. */
export const LIVE_LINES_MAX = 3000;
/** Upper bound once older history has been prepended. */
export const HISTORY_LINES_MAX = 5000;

export type LogsFilters = {
  q: string;
  level: "all" | LogLine["level"];
};

export type LogsPageState = {
  lines: LogLine[];
  filters: LogsFilters;
  /** Paused: incoming live lines are dropped and the view stops auto-scrolling. */
  paused: boolean;
  /** Smallest persisted ID in the current window, or 0 for an unpersisted stream. */
  beforeId: number;
  hasMore: boolean;
  historyLoaded: boolean;
  requests: Requests<"history">;
};

export type LogsPageAction =
  | RequestAction<"history">
  | { type: "linesReplaced"; lines: LogLine[] }
  | { type: "lineReceived"; line: LogLine }
  | { type: "linesReceived"; lines: LogLine[] }
  | { type: "olderLoaded"; items: LogLine[]; hasMore: boolean }
  | { type: "queryChanged"; q: string }
  | { type: "levelChanged"; level: LogsFilters["level"] }
  | { type: "pauseToggled" }
  | { type: "cleared" };

export const initialLogsPageState: LogsPageState = {
  lines: [],
  filters: { q: "", level: "all" },
  paused: false,
  beforeId: 0,
  hasMore: false,
  historyLoaded: false,
  requests: createRequests(["history"]),
};

function withLines(state: LogsPageState, lines: LogLine[], historyHasMore?: boolean): LogsPageState {
  let beforeId = 0;
  for (const line of lines) {
    if (line.db_id && (!beforeId || line.db_id < beforeId)) beforeId = line.db_id;
  }
  // Keep the server's answer for this cursor until old rows leave the window.
  const canPage = historyHasMore ?? (beforeId !== state.beforeId || state.hasMore);
  const hasMore = canPage && beforeId > 1 && lines.length < HISTORY_LINES_MAX;
  return { ...state, lines, beforeId, hasMore };
}

function appendLive(state: LogsPageState, fresh: LogLine[]): LogsPageState {
  // A user can load older rows before the live tail reaches its limit.
  const limit = state.historyLoaded ? HISTORY_LINES_MAX : LIVE_LINES_MAX;
  const merged = state.lines.concat(fresh);
  return withLines(state, merged.length > limit ? merged.slice(-limit) : merged);
}

/** Prepends older history lines, giving them synthetic seq numbers below the current minimum so seq dedup keeps working. */
function prependOlder(lines: LogLine[], items: LogLine[]): LogLine[] {
  const minSeq = lines.reduce((m, l) => Math.min(m, l.seq ?? 0), 0);
  const older = items.map((l, i) => ({ ...l, seq: minSeq - items.length + i }));
  // Prepend, dedup by db_id, cap.
  const merged = [...older, ...lines];
  const seen = new Set<number>();
  const deduped = merged.filter((l) => {
    if (!l.db_id) return true;
    if (seen.has(l.db_id)) return false;
    seen.add(l.db_id);
    return true;
  });
  return deduped.slice(-HISTORY_LINES_MAX);
}

export function logsPageReducer(state: LogsPageState, action: LogsPageAction): LogsPageState {
  if (isRequestAction<"history">(action)) return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "linesReplaced":
      return withLines({ ...state, historyLoaded: false }, action.lines, true);
    case "lineReceived":
      if (state.paused || state.lines.some((line) => line.seq === action.line.seq)) return state;
      return appendLive(state, [action.line]);
    case "linesReceived": {
      if (state.paused || !action.lines.length) return state;
      const seen = new Set(state.lines.map((line) => line.seq));
      const fresh: LogLine[] = [];
      for (const line of action.lines) {
        if (seen.has(line.seq)) continue;
        seen.add(line.seq);
        fresh.push(line);
      }
      return fresh.length ? appendLive(state, fresh) : state;
    }
    case "olderLoaded": {
      if (!action.items.length || state.lines.length >= HISTORY_LINES_MAX) return setSlice(state, "hasMore", false);
      return withLines({ ...state, historyLoaded: true }, prependOlder(state.lines, action.items), action.hasMore);
    }
    case "queryChanged":
      return { ...state, filters: { ...state.filters, q: action.q } };
    case "levelChanged":
      if (action.level === state.filters.level) return state;
      return { ...state, filters: { ...state.filters, level: action.level } };
    case "pauseToggled":
      return { ...state, paused: !state.paused };
    case "cleared":
      return { ...initialLogsPageState, filters: state.filters, paused: state.paused };
  }
}
