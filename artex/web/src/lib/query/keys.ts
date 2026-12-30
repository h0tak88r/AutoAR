import type { FindingQuery } from "@/lib/types";

export const queryKeys = {
  me: () => ["me"] as const,
  answeredModel: (session: string, task?: string) => ["answeredModel", session, task] as const,
  agents: () => ["agents"] as const,
  agentModels: () => ["agentModels"] as const, // AutoAR
  providerModels: (provider: string) => ["providerModels", provider] as const, // AutoAR
  settings: () => ["settings"] as const,
  noiseStatus: () => ["noiseStatus"] as const,
  proxyPool: () => ["proxyPool"] as const,
  mcpServers: () => ["mcpServers"] as const,
  mcpTools: (id: number) => ["mcpTools", id] as const,
  resourceVisibilityOf: (kind: string) => ["resourceVisibility", kind] as const,
  resourceVisibility: (kind: string, id: number) => ["resourceVisibility", kind, id] as const,
  activeFindingRetests: () => ["activeFindingRetests"] as const,
  findingAssetTreeAll: () => ["findingAssetTree"] as const,
  findingAssetTree: (q: Partial<FindingQuery>) => ["findingAssetTree", q] as const,
  findingGroupsAll: () => ["findingGroups"] as const,
  findingGroups: (q: Partial<FindingQuery>) => ["findingGroups", q] as const,
  findingLineage: (id: string) => ["findingLineage", id] as const,
  findingPoCBundle: (id: string, contextTask?: string) => ["findingPoCBundle", id, contextTask] as const,
  findingRetests: (id: string) => ["findingRetests", id] as const,
  findingsPageAll: () => ["findingsPage"] as const,
  findingsPage: (q: Partial<FindingQuery>) => ["findingsPage", q] as const,
  findingStats: (company?: string) => ["findingStats", company] as const,
  findingTrafficDetail: (id: string, bindingId: string | null, contextTask?: string) =>
    ["findingTrafficDetail", id, bindingId, contextTask] as const,
  findingTraffic: (id: string, contextTask?: string) => ["findingTraffic", id, contextTask] as const,
  getFindingAll: (id: string) => ["getFinding", id] as const,
  getFinding: (id: string, contextTaskId?: string) => ["getFinding", id, contextTaskId] as const,
  traffic: (
    page: number,
    size: number,
    q?: {
      taskId?: string;
      host: string;
      method: string;
      q: string;
      body?: string;
      path?: string;
      status?: string;
      rewritten?: string;
      respMin?: string;
      respMax?: string;
      since?: string;
      until?: string;
      sort?: string;
      order?: string;
      company?: number | null;
    },
  ) => ["traffic", page, size, q] as const,
  trafficHosts: () => ["trafficHosts"] as const,
  trafficExchange: (id: string | null) => ["trafficExchange", id] as const,
  trafficHooks: () => ["trafficHooks"] as const,
  trafficHookVersions: (id: number) => ["trafficHookVersions", id] as const,
  tools: () => ["tools"] as const,
  skills: () => ["skills"] as const,
  getAgent: (key: string) => ["getAgent", key] as const,
  agentTriggers: (key: string) => ["agentTriggers", key] as const,
  llmProfiles: () => ["llmProfiles"] as const,
  interceptRules: () => ["interceptRules"] as const,
  interceptGetToolConfig: () => ["interceptGetToolConfig"] as const,
  interceptGetJudgeConfig: () => ["interceptGetJudgeConfig"] as const,
  interceptJudgeUsage: (days: number) => ["interceptJudgeUsage", days] as const,
  assetInterceptRules: () => ["assetInterceptRules"] as const,
  notifyMeta: () => ["notifyMeta"] as const,
  notifyChannels: () => ["notifyChannels"] as const,
  notifyDeliveriesAll: () => ["notifyDeliveries"] as const,
  notifyDeliveries: (q: { channelId?: number; state?: string; page: number; pageSize: number }) =>
    ["notifyDeliveries", q] as const,
  chatBridges: () => ["chatBridges"] as const,
  llmPool: () => ["llmPool"] as const,
  llmRetryPolicy: () => ["llmRetryPolicy"] as const,
  previewLLMPolicy: (input: string) => ["previewLLMPolicy", input] as const,
  missingSkills: () => ["missingSkills"] as const,
  skillVisibilityAll: () => ["skillVisibility"] as const,
  skillVisibility: (name: string) => ["skillVisibility", name] as const,
  skillUsage: (name: string, limit: number) => ["skillUsage", name, limit] as const,
  readSkillFile: (name: string, file: string) => ["readSkillFile", name, file] as const,
  taskJepa: (taskId: string) => ["taskJepa", taskId] as const,
};
