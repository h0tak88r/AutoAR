import type { ReactNode } from "react";

import { StatusBadge } from "@/components/status-badge";
import { intlLocale, t } from "@/i18n";
import { formatBytes } from "@/lib/format";
import type { TaskArchive } from "@/lib/types";

function OverviewField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 space-y-1">
      <dt className="text-muted-foreground text-xs">{label}</dt>
      <dd className="whitespace-pre-wrap [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

function displayCount(value: number | undefined): string {
  return value === undefined ? "—" : value.toLocaleString(intlLocale);
}

function CountSection({
  title,
  counts,
  renderName = (name) => name,
}: {
  title: string;
  counts?: Record<string, number>;
  renderName?: (name: string) => ReactNode;
}) {
  const rows = Object.entries(counts ?? {}).sort(
    ([left, a], [right, b]) => b - a || left.localeCompare(right, intlLocale),
  );
  return (
    <section className="min-w-0 space-y-2 rounded-lg border p-3">
      <h3 className="font-semibold text-sm">{title}</h3>
      {rows.length === 0 ? (
        <p className="text-muted-foreground text-xs">{t("No data")}</p>
      ) : (
        <dl className="space-y-1">
          {rows.map(([name, count]) => (
            <div key={name} className="flex items-center justify-between gap-3">
              <dt className="min-w-0 text-xs [overflow-wrap:anywhere]">{renderName(name)}</dt>
              <dd className="shrink-0 tabular-nums">{displayCount(count)}</dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}

export function TaskArchiveOverview({ archive }: { archive: TaskArchive }) {
  const archivedAt = archive.archived_at ? new Date(archive.archived_at) : null;
  const stats = archive.aggregate_stats;
  const tokens = stats?.tokens;
  const warnings = [...new Set(archive.warnings ?? [])];
  const sources = Array.isArray(archive.source_task_ids) ? archive.source_task_ids : [];
  const taskName = archive.task_name || t("AutoAi run #{id}", { id: archive.task_id });
  let categoryName = archive.category_name;
  if (!categoryName) categoryName = archive.category_id ? `#${archive.category_id}` : t("Uncategorized");
  let storageType = "—";
  if (archive.storage === "s3") storageType = t("Object storage");
  if (archive.storage === "local") storageType = t("Local storage");
  return (
    <div className="space-y-4">
      <dl className="space-y-3">
        <OverviewField label={t("AutoAi run name")}>{taskName}</OverviewField>
        <OverviewField label={t("Description")}>{archive.task_description || "—"}</OverviewField>
        <OverviewField label={t("Goal")}>{archive.task_goal || "—"}</OverviewField>
      </dl>

      <dl className="grid grid-cols-1 gap-3 rounded-lg border p-3 sm:grid-cols-2">
        <OverviewField label={t("Original status")}>
          <StatusBadge domain="task" value={archive.original_status} dot />
        </OverviewField>
        <OverviewField label={t("Category")}>{categoryName}</OverviewField>
        <OverviewField label={t("Archived at")}>
          {archivedAt && !Number.isNaN(archivedAt.getTime()) ? archivedAt.toLocaleString(intlLocale) : "—"}
        </OverviewField>
        <OverviewField label={t("Source AutoAi runs")}>
          {sources.length ? sources.map((id) => `#${id}`).join(", ") : "—"}
        </OverviewField>
        <OverviewField label={t("Original size")}>{formatBytes(archive.original_size, { empty: "—" })}</OverviewField>
        <OverviewField label={t("Compressed size")}>
          {formatBytes(archive.compressed_size, { empty: "—" })}
        </OverviewField>
        <OverviewField label={t("Storage type")}>{storageType}</OverviewField>
      </dl>

      <section className="space-y-2 rounded-lg border p-3">
        <h3 className="font-semibold text-sm">{t("Token usage")}</h3>
        <dl className="grid grid-cols-2 gap-3 tabular-nums sm:grid-cols-3">
          <OverviewField label={t("Calls")}>{displayCount(tokens?.calls)}</OverviewField>
          <OverviewField label={t("Input tokens")}>{displayCount(tokens?.input_tokens)}</OverviewField>
          <OverviewField label={t("Output tokens")}>{displayCount(tokens?.output_tokens)}</OverviewField>
          <OverviewField label={t("Cache read")}>{displayCount(tokens?.cache_read_tokens)}</OverviewField>
          <OverviewField label={t("Cache write")}>{displayCount(tokens?.cache_write_tokens)}</OverviewField>
        </dl>
      </section>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <CountSection title={t("Skills")} counts={stats?.skills} />
        <CountSection title={t("Tools")} counts={stats?.tools} />
        <CountSection
          title={t("Findings")}
          counts={stats?.findings}
          renderName={(name) => <StatusBadge domain="severity" value={name} />}
        />
        <CountSection title={t("Data records")} counts={archive.data_counts} />
      </div>

      {archive.error && (
        <section className="space-y-1 rounded-lg border border-destructive/30 p-3 text-destructive">
          <h3 className="font-semibold text-sm">{t("Error")}</h3>
          <p className="whitespace-pre-wrap text-xs [overflow-wrap:anywhere]">{archive.error}</p>
        </section>
      )}
      {warnings.length > 0 && (
        <section className="space-y-2 rounded-lg border border-amber-500/30 p-3 text-amber-700 dark:text-amber-400">
          <h3 className="font-semibold text-sm">{t("Warnings")}</h3>
          <ul className="list-disc space-y-1 ps-4 text-xs">
            {warnings.map((warning) => (
              <li key={warning} className="whitespace-pre-wrap [overflow-wrap:anywhere]">
                {warning}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
