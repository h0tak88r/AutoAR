// Display logic of the task egress card (overview tab), extracted so it can be
// unit-tested with `node --test` (#1066). The card shows the newest proxy
// decisions from the per-task audit tail; two details were only correct inside
// the component: the "older entries are not shown" notice ignored the card's
// own cap (silent truncation between 11 and 100 entries), and the row key was
// built from the entry fields alone (two identical hits in the same timestamp
// collided).

// egressRecentLimit is how many decision rows the card renders.
export const egressRecentLimit = 10;

// TaskEgressEntryLike is the structural subset of an audit entry the helpers
// read (api.TaskEgressEntry satisfies it).
export type TaskEgressEntryLike = {
  ts: string;
  host: string;
  port: number;
  resolved_ip: string;
  protocol: string;
  decision: string;
  bytes: number;
};

// newestFirstEgressEntries orders the entries newest first — whether the
// backend appended them oldest- or newest-first — and caps them at limit.
export function newestFirstEgressEntries<T extends TaskEgressEntryLike>(entries: T[], limit: number): T[] {
  return [...entries].sort((a, b) => b.ts.localeCompare(a.ts)).slice(0, limit);
}

// olderEgressEntriesHidden reports whether the "Older entries are not shown."
// notice must appear: the backend truncated the audit tail (entriesTruncated),
// or the card's own cap hides entries the response still carries.
export function olderEgressEntriesHidden(entryCount: number, shownCount: number, entriesTruncated: boolean): boolean {
  return entriesTruncated || entryCount > shownCount;
}

// egressEntryKey builds the React key of one rendered row. The index keeps the
// key unique when two identical hits share a timestamp, host, port, protocol
// and byte count; the list is a static slice, never reordered in place.
export function egressEntryKey(index: number, entry: TaskEgressEntryLike): string {
  return `${index}-${entry.ts}-${entry.host}-${entry.port}-${entry.protocol}-${entry.bytes}`;
}
