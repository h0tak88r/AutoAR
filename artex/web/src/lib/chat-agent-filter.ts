export interface AgentFilterConversation {
  id: number;
  agent_key: string;
}

export interface AgentFilterOption {
  key: string;
}

// Keep the open conversation only when it still matches the active agent filter.
export function nextSelectedIdForAgentFilter(
  selectedId: number | null,
  conversations: readonly AgentFilterConversation[],
  nextFilter: string | null,
): number | null {
  if (selectedId === null || nextFilter === null) return selectedId;
  const open = conversations.find((c) => c.id === selectedId);
  if (!open || open.agent_key !== nextFilter) return null;
  return selectedId;
}

// Resolve DraftChat's agent picker value when mounting, when agents finish
// loading, or when the sidebar agent filter changes.
export function resolveDraftAgentKey(
  currentKey: string,
  agents: readonly AgentFilterOption[],
  defaultAgentKey: string | null,
  filterChanged: boolean,
): string {
  const hasKey = (key: string) => agents.some((a) => a.key === key);
  if (defaultAgentKey && hasKey(defaultAgentKey)) {
    if (filterChanged || !currentKey || !hasKey(currentKey)) {
      return defaultAgentKey;
    }
  }
  if (filterChanged && defaultAgentKey === null && hasKey("auto")) {
    return "auto";
  }
  if (currentKey && hasKey(currentKey)) return currentKey;
  if (hasKey("auto")) return "auto";
  return "";
}
