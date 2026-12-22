import type { TokenDays } from "./dashboard-page.reducer";

/** Daily buckets use UTC, and today counts toward the selected range. */
export function firstTokenDay(days: TokenDays, now = Date.now()): string {
  const start = new Date(now);
  start.setUTCDate(start.getUTCDate() - (days - 1));
  return start.toISOString().slice(0, 10);
}
