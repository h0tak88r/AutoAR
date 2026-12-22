import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";

export function StatTile({ label, value, hint, tone }: { label: string; value: string; hint?: string; tone?: string }) {
  return (
    <Card size="sm" className="gap-1">
      <CardContent>
        <p className="text-muted-foreground text-xs">{label}</p>
        <p className={`text-lg font-semibold ${tone === "red" ? "text-rose-600" : ""}`}>{value}</p>
        {hint && <p className={`text-xs ${tone === "red" ? "text-rose-600" : "text-muted-foreground"}`}>{hint}</p>}
      </CardContent>
    </Card>
  );
}

// formatBacklog renders backlog milliseconds as a human-readable magnitude.
export function formatBacklog(ms: number): string {
  if (!ms) return "—";
  const seconds = Math.round(ms / 1000);
  if (seconds < 60) return t("{n}s", { n: seconds });
  const minutes = Math.round(ms / 60_000);
  if (minutes < 60) return t("{n}min", { n: minutes });
  // Round in tenths first so 69 minutes (1.15h) rounds up even in floating point.
  const tenths = Math.round(ms / 360_000);
  return t("{n}h", { n: (tenths / 10).toFixed(1) });
}
