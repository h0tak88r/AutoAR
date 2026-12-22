"use client";

import * as React from "react";

import { BookOpenIcon, CodeIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Markdown } from "@/components/markdown";
import { ScrollToEndArea } from "@/components/scroll-to-bottom-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { t } from "@/i18n";
import { type EvidenceValue, type ParsedEvidence, parseFindingEvidence } from "@/lib/finding-evidence";
import type { Finding } from "@/lib/types";

const labels = new Map([
  ["poc", t("Evidence / PoC")],
  ["evidence", t("Evidence")],
  ["steps", t("Steps")],
  ["request", t("Request")],
  ["response", t("Response")],
  ["traffic_ids", t("Traffic IDs")],
  ["fact_ids", t("Fact IDs")],
]);

function EvidenceData({ value, depth = 0 }: { value: EvidenceValue; depth?: number }) {
  if (value === null || typeof value !== "object") {
    return <span className="whitespace-pre-wrap">{value === "" ? '""' : String(value)}</span>;
  }

  // Deep or very wide records remain available in full in the raw view.
  if (depth >= 6) return <span className="text-muted-foreground">{t("View the full value in Raw.")}</span>;
  const entries = Object.entries(value);
  if (!entries.length) return <span className="text-muted-foreground">{t("None")}</span>;
  const visible = entries.slice(0, 100);
  return (
    <>
      {Array.isArray(value) ? (
        <ol className="list-decimal space-y-1 pl-5 marker:text-muted-foreground">
          {visible.map(([index, item]) => (
            <li key={index} className="pl-1">
              <EvidenceData value={item} depth={depth + 1} />
            </li>
          ))}
        </ol>
      ) : (
        <dl className="space-y-1 border-l-2 pl-3">
          {visible.map(([key, item]) => (
            <div key={key} className="flex flex-wrap items-baseline gap-x-3">
              <dt className="font-mono text-muted-foreground text-xs">{key}</dt>
              <dd className="min-w-0">
                <EvidenceData value={item} depth={depth + 1} />
              </dd>
            </div>
          ))}
        </dl>
      )}
      {visible.length < entries.length && <p className="text-muted-foreground">{t("View the full value in Raw.")}</p>}
    </>
  );
}

function EvidenceField({ name, value }: { name: string; value: EvidenceValue }) {
  if ((name === "request" || name === "response") && typeof value === "string") {
    return <pre className="whitespace-pre-wrap rounded-md bg-muted/50 p-3 font-mono text-xs leading-5">{value}</pre>;
  }
  if (name === "evidence" && typeof value === "string") return <Markdown text={value} />;
  if (
    (name === "traffic_ids" || name === "fact_ids") &&
    Array.isArray(value) &&
    value.length > 0 &&
    value.length <= 100 &&
    value.every((id) => typeof id === "string" || typeof id === "number")
  ) {
    return <code className="text-xs">{value.join(", ")}</code>;
  }
  return <EvidenceData value={value} />;
}

function FormattedEvidence({ evidence }: { evidence: ParsedEvidence }) {
  const { content, fields } = evidence;
  return (
    <div className="space-y-3 [&_p]:whitespace-pre-wrap [&_p>code]:[word-break:normal]">
      {typeof content === "string" && <Markdown text={content} />}
      {content !== undefined && typeof content !== "string" && <EvidenceData value={content} />}
      {fields.length > 0 && (
        <dl className="divide-y border-t">
          {fields.map(([name, value]) => (
            <div
              key={name}
              className="grid min-w-0 gap-x-4 gap-y-1.5 py-3 last:pb-0 @lg:grid-cols-[8rem_minmax(0,1fr)]"
            >
              <dt className="pt-0.5 font-medium text-muted-foreground text-xs">{labels.get(name) ?? name}</dt>
              <dd className="min-w-0">
                <EvidenceField name={name} value={value} />
              </dd>
            </div>
          ))}
        </dl>
      )}
      {content === undefined && !fields.length && <p className="text-muted-foreground">{t("(no evidence)")}</p>}
    </div>
  );
}

export function FindingEvidenceView({ finding }: { finding: Finding }) {
  const [raw, setRaw] = React.useState(false);
  const evidence = React.useMemo(() => parseFindingEvidence(finding.evidence), [finding.evidence]);
  return (
    <Card className="@container wrap-anywhere gap-3">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <h2 className="font-semibold">{t("Evidence / PoC")}</h2>
          {evidence?.author && (
            <Badge variant="secondary" className="h-auto max-w-full whitespace-normal py-0.5 font-normal">
              {t("Recorded by {name}", { name: evidence.author })}
            </Badge>
          )}
        </div>
        {evidence && (
          <div className="flex items-center gap-1">
            <Button type="button" size="sm" variant="outline" onClick={() => setRaw(!raw)}>
              {raw ? <BookOpenIcon /> : <CodeIcon />}
              {raw ? t("Formatted") : t("Raw")}
            </Button>
            <CopyButton
              text={finding.evidence}
              variant="ghost"
              label={
                <>
                  {t("Copy")}
                  <span className="sr-only"> {t("Evidence")}</span>
                </>
              }
            />
          </div>
        )}
      </CardHeader>
      <CardContent className="space-y-4">
        {evidence ? (
          <ScrollToEndArea key={String(raw)} contentKey={finding.evidence} viewportClassName="max-h-[52dvh]">
            {raw ? (
              <pre className="whitespace-pre-wrap rounded-lg border bg-muted/50 p-3 font-mono text-xs leading-5">
                {finding.evidence}
              </pre>
            ) : (
              <FormattedEvidence evidence={evidence} />
            )}
          </ScrollToEndArea>
        ) : (
          <p className="text-muted-foreground">{t("(no evidence)")}</p>
        )}
        {finding.counterevidence?.trim() && (
          <section className="border-amber-500/60 border-l-2 pl-3">
            <h3 className="mb-1 font-medium">{t("Counterevidence")}</h3>
            <p className="whitespace-pre-wrap leading-relaxed">{finding.counterevidence}</p>
          </section>
        )}
        {finding.confidence_rationale?.trim() && (
          <section className="border-l-2 pl-3">
            <h3 className="mb-1 font-medium">{t("Confidence rationale")}</h3>
            <p className="whitespace-pre-wrap leading-relaxed">{finding.confidence_rationale}</p>
          </section>
        )}
      </CardContent>
    </Card>
  );
}
