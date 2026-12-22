import { t } from "@/i18n";

/** Milliseconds in human terms, only echoed next to the input so nobody counts zeros. */
export function humanMs(ms: number) {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  if (ms < 1000) return t("{n}ms", { n: ms });
  const seconds = Number((ms / 1000).toFixed(2));
  if (seconds < 60) return t("{n}s", { n: seconds });
  return t("{n}min", { n: Number((ms / 60_000).toFixed(2)) });
}
