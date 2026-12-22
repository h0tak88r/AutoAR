export type RecordHistoryEntry = { id: string | number };

export function createRecordHistoryCache(limit = 100) {
  const entries = new Map<string, RecordHistoryEntry>();

  return {
    get<T extends RecordHistoryEntry>(cacheKey: string): T | undefined {
      return entries.get(cacheKey) as T | undefined;
    },
    remember<T extends RecordHistoryEntry>(cacheKey: string, row: T): void {
      entries.delete(cacheKey);
      entries.set(cacheKey, row);
      while (entries.size > limit) {
        const oldest = entries.keys().next().value;
        if (oldest === undefined) break;
        entries.delete(oldest);
      }
    },
    evict<T extends RecordHistoryEntry>(prefix: string, predicate?: (row: T) => boolean): void {
      for (const [key, row] of entries) {
        if (!key.startsWith(prefix)) continue;
        if (!predicate || predicate(row as T)) {
          entries.delete(key);
        }
      }
    },
  };
}

// Inspectors have no detail route. Cache visited rows in memory so back/forward
// can reopen them even after changing pages or filters. Do not put payloads in
// history.state, localStorage or URLs. A reload resolves against the loaded rows.
export const recordHistoryCache = createRecordHistoryCache(100);
