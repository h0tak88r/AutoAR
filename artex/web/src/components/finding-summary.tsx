import { CopyButton } from "@/components/copy-button";
import { Card } from "@/components/ui/card";
import { t } from "@/i18n";
import type { Finding } from "@/lib/types";

export function FindingSummary({ finding }: { finding: Partial<Pick<Finding, "summary" | "assets">> }) {
  const assets = finding.assets ?? [];
  const hasSummary = Boolean(finding.summary?.trim());
  return (
    <Card className="@container wrap-anywhere gap-0 py-0">
      <div className="grid @3xl:grid-cols-[minmax(0,1.8fr)_minmax(0,1fr)] @3xl:divide-x divide-y @3xl:divide-y-0">
        <section className="min-w-0 p-4">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-semibold">{t("Summary")}</h2>
            {hasSummary && (
              <CopyButton
                text={finding.summary}
                size="xs"
                variant="ghost"
                label={
                  <>
                    {t("Copy")}
                    <span className="sr-only"> {t("Summary")}</span>
                  </>
                }
              />
            )}
          </div>
          {hasSummary ? (
            <p className="whitespace-pre-wrap leading-6">{finding.summary}</p>
          ) : (
            <p className="text-muted-foreground">{t("(no digest)")}</p>
          )}
        </section>
        <section className="min-w-0 p-4">
          <h2 className="mb-2 font-semibold">{t("Assets involved · {count}", { count: assets.length })}</h2>
          {assets.length ? (
            <ul className="max-h-48 divide-y overflow-auto">
              {assets.map((asset) => (
                <li key={asset.id} className="flex items-baseline gap-2 py-1.5 text-xs">
                  <span className="max-w-1/3 shrink-0 text-muted-foreground">{asset.type}</span>
                  <code className="min-w-0">{asset.label}</code>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-muted-foreground">{t("Not recorded")}</p>
          )}
        </section>
      </div>
    </Card>
  );
}
