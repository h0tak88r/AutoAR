import { t } from "@/i18n";
import type { HuntCost } from "@/lib/types";

/** Dollars of a hunt: $5.16, less than a cent as <$0.01. */
export function formatUSD(usd: number): string {
  return usd > 0 && usd < 0.01 ? "<$0.01" : `$${usd.toFixed(2)}`;
}

/** What the model calls of a hunt cost so far, and in its title how that is counted. */
export function HuntCostText({ cost }: { cost?: HuntCost }) {
  if (!cost) return <span className="text-muted-foreground">—</span>;
  const { usd, plan_calls: plan, unpriced_calls: unpriced } = cost;
  const title = [
    usd > 0 && t("Estimated from the tokens of each call and DeepSeek's list price at that hour."),
    plan > 0 && t("{count} calls ran on the Claude plan, which has a fixed price.", { count: plan }),
    unpriced > 0 && t("{count} calls are not counted, because their price is not known.", { count: unpriced }),
  ];
  let text = formatUSD(usd);
  if (usd === 0 && plan > 0) text = t("Claude plan");
  else if (usd === 0 && unpriced > 0) text = "?";
  return (
    <span className={usd > 0 ? undefined : "text-muted-foreground"} title={title.filter(Boolean).join(" ")}>
      {text}
    </span>
  );
}
