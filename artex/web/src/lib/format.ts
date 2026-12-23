// Shared display formatters (sizes, token counts, durations, timestamps), so every
// page renders the same value the same way.

import { intlLocale, t } from "@/i18n";

const BYTE_UNITS = ["B", "KB", "MB", "GB"] as const;

/** Human file size: 512 B, 1.5 KB, 3.2 MB, 2.0 GB. Missing or non-positive sizes render as `empty` (default "0 B"). */
export function formatBytes(bytes: number | null | undefined, { empty = "0 B" }: { empty?: string } = {}): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes <= 0) return empty;
  let value = bytes;
  let unit = 0;
  // From 1023.95 the one-decimal value would round up to "1024.0", so move to the next unit there.
  while (value >= (unit === 0 ? 1024 : 1023.95) && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit++;
  }
  return unit === 0 ? `${value} B` : `${value.toFixed(1)} ${BYTE_UNITS[unit]}`;
}

/** How long ago ts was, in words; empty when either time is not known. */
export function relTime(ts: number, now: number): string {
  if (!now || !ts) return "";
  const sec = Math.max(0, (now - ts) / 1000);
  if (sec < 60) return t("just now");
  if (sec < 3600) return t("{count} minutes ago", { count: Math.floor(sec / 60) });
  if (sec < 86400) return t("{count} hours ago", { count: Math.floor(sec / 3600) });
  return t("{count} days ago", { count: Math.floor(sec / 86400) });
}

/** Compact token count: 950, 1.2k, 25k, 123.5k, 12.5M (one decimal, a trailing ".0" dropped). */
export function formatTokens(n: number): string {
  // Round in tenths of the unit first: 1150 / 100 is exactly 11.5, but
  // (1150 / 1000).toFixed(1) rounds down to "1.1" in binary floating point.
  // From 999,950 the "k" value would round up to "1000k", so switch to "M" there.
  if (n >= 999_950) return `${Math.round(n / 100_000) / 10}M`;
  if (n >= 1000) return `${Math.round(n / 100) / 10}k`;
  return String(n);
}

/** Elapsed time from milliseconds: 42s, 3m05s, 2h07m. Non-finite or negative values render as "0s". */
export function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "0s";
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  return `${h}h${String(m % 60).padStart(2, "0")}m`;
}

/**
 * Short local timestamp: "11-26 14:03:22" (month-day hour:minute:second in the UI locale).
 * `seconds: false` drops the seconds, `year: true` prefixes a 2-digit year, and a
 * missing or invalid value renders as `empty`.
 */
export function formatShortDateTime(
  value: string | number | null | undefined,
  { seconds = true, year = false, empty = "" }: { seconds?: boolean; year?: boolean; empty?: string } = {},
): string {
  if (value == null || value === "") return empty;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return empty;
  return date.toLocaleString(intlLocale, {
    ...(year ? { year: "2-digit" as const } : {}),
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    ...(seconds ? { second: "2-digit" as const } : {}),
  });
}
