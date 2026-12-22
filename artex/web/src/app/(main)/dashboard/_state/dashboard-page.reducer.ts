import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type {
  Activity,
  Agent,
  ConvTokenSummary,
  Finding,
  InterceptPending,
  LLMProfile,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  TokenTotal,
  Tool,
  TrafficExchange,
  UsageStats,
} from "@/lib/types";

export type TokenVersion = "old" | "new";
/** "all" = every profile; a number (or null for the default bucket) = one profile. */
export type TokenTab = number | null | "all";
export type TokenDays = 7 | 30 | 90 | 180 | 365;

/** Fast-poll sources (every 5s), fetched together and applied in one dispatch. */
export type DashboardLive = {
  findings: Finding[];
  stats: Stats | null;
  settings: Settings | null;
  pending: InterceptPending[];
  activity: Activity[];
  tokens: TokenTotal | null;
  convTokens: ConvTokenSummary[];
};

/** Slow-poll sources (every 15s): traffic, assets and mostly static system config. */
export type DashboardSystem = {
  /** The newest exchanges only; trafficCount is how many there are. */
  traffic: TrafficExchange[];
  trafficCount: number;
  assetCounts: Record<string, number>;
  agents: Agent[];
  mcpServers: MCPServer[];
  skills: SkillItem[];
  tools: Tool[];
  llmProfiles: LLMProfile[];
  usageStats: UsageStats | null;
};

export type TokenView = {
  /** Data source: old = activity (task.tokens + conversations), new = the llm_usage metering ledger. */
  version: TokenVersion;
  tab: TokenTab;
  days: TokenDays;
};

export type DashboardPageState = {
  /** Polled on its own: the task list is the most expensive source. */
  tasks: Task[];
  live: DashboardLive;
  system: DashboardSystem;
  tokenView: TokenView;
};

export type DashboardPageAction =
  | { type: "tasksLoaded"; tasks: Task[] }
  | { type: "liveLoaded"; live: DashboardLive }
  | { type: "systemLoaded"; system: DashboardSystem }
  | { type: "tokenViewChanged"; patch: Partial<TokenView> };

export const initialDashboardPageState: DashboardPageState = {
  tasks: [],
  live: {
    findings: [],
    stats: null,
    settings: null,
    pending: [],
    activity: [],
    tokens: null,
    convTokens: [],
  },
  system: {
    traffic: [],
    trafficCount: 0,
    assetCounts: {},
    agents: [],
    mcpServers: [],
    skills: [],
    tools: [],
    llmProfiles: [],
    usageStats: null,
  },
  tokenView: { version: "old", tab: "all", days: 30 },
};

export function dashboardPageReducer(state: DashboardPageState, action: DashboardPageAction): DashboardPageState {
  switch (action.type) {
    case "tasksLoaded":
      return action.tasks === state.tasks ? state : { ...state, tasks: action.tasks };
    case "liveLoaded":
      return JSON.stringify(action.live) === JSON.stringify(state.live) ? state : { ...state, live: action.live };
    case "systemLoaded": {
      const { tab } = state.tokenView;
      if (typeof tab === "number" && !action.system.llmProfiles.some((profile) => Number(profile.id) === tab)) {
        return { ...state, system: action.system, tokenView: { ...state.tokenView, tab: "all" } };
      }
      return JSON.stringify(action.system) === JSON.stringify(state.system)
        ? state
        : { ...state, system: action.system };
    }
    case "tokenViewChanged":
      return setSlice(state, "tokenView", mergePatch(state.tokenView, action.patch));
  }
}
