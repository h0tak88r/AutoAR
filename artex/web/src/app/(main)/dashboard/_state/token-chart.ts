import type { ConvTokenSummary, Task, UsageStats } from "@/lib/types";

import type { TokenDays, TokenTab } from "./dashboard-page.reducer";

/** Daily buckets use UTC, and today counts toward the selected range. */
export function firstTokenDay(days: TokenDays, now = Date.now()): string {
  const start = new Date(now);
  start.setUTCDate(start.getUTCDate() - (days - 1));
  return start.toISOString().slice(0, 10);
}

type DailyFilter = {
  /** First UTC day to include, from firstTokenDay. */
  cutoff: string;
  tab: TokenTab;
  /** Records without a profile of their own count toward the default one. */
  defaultProfileId: number | null;
};

type TokenRecord = {
  date: string;
  profileId: number | null;
  input: number;
  output: number;
  cacheRead: number;
};

/** One stacked bar per day for the selected profile and range, oldest first. */
function dailyBars(records: TokenRecord[], { cutoff, tab }: DailyFilter) {
  const days = new Map<string, { input: number; output: number; cacheRead: number }>();
  for (const r of records) {
    if (r.date < cutoff) continue;
    if (tab !== "all" && r.profileId !== tab) continue;
    // Cache reads are part of input. Bound them per record so excess reads cannot
    // consume another record's uncached input. Cache writes stay in input.
    const cacheRead = Math.min(r.input, Math.max(0, r.cacheRead));
    const prev = days.get(r.date) ?? { input: 0, output: 0, cacheRead: 0 };
    days.set(r.date, {
      input: prev.input + (r.input - cacheRead),
      output: prev.output + r.output,
      cacheRead: prev.cacheRead + cacheRead,
    });
  }
  return [...days.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
}

/** Old view: task and conversation totals, dated by when each was created. */
export function dailyTokensOld(tasks: Task[], conversations: ConvTokenSummary[], filter: DailyFilter) {
  const records = [...tasks.map((task) => ({ ...task, ...task.tokens })), ...conversations].map((r) => ({
    date: r.created_at.slice(0, 10),
    profileId: r.llm_profile_id ?? filter.defaultProfileId,
    input: r.input_tokens ?? 0,
    output: r.output_tokens ?? 0,
    cacheRead: r.cache_read_tokens ?? 0,
  }));
  return dailyBars(records, filter);
}

/** New view: the llm_usage ledger's per-day, per-profile rows. */
export function dailyTokensNew(
  daily: UsageStats["daily"],
  profileIdByName: ReadonlyMap<string, number>,
  filter: DailyFilter,
) {
  const records = daily.map((d) => ({
    date: d.date,
    profileId: profileIdByName.get(d.profile_name) ?? filter.defaultProfileId,
    input: d.input_tokens,
    output: d.output_tokens,
    cacheRead: d.cache_read_tokens,
  }));
  return dailyBars(records, filter);
}
