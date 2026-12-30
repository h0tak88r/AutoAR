"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";
import {
  CheckCircle2Icon,
  ChevronDownIcon,
  DownloadIcon,
  FlaskConicalIcon,
  PlayIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { intlLocale, t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import {
  buildVerifyReplayRequest,
  formatPoCStepTarget,
  POC_DEFAULT_TIMEOUT_SECONDS,
  POC_MAX_TIMEOUT_SECONDS,
  POC_MIN_TIMEOUT_SECONDS,
  type PoCDownloadFormat,
  parsePoCTimeoutInput,
  pocCompletenessVariant,
  summarizePoCBundle,
  verifyVerdictVariant,
} from "@/lib/finding-poc";
import { OPENED_RECORD } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type {
  PoCBundle,
  PoCCompleteness,
  PoCStep,
  StepEvalResult,
  VerifyReplayResponse,
  VerifyReplayVerdict,
} from "@/lib/types";
import { cn } from "@/lib/utils";

function completenessLabel(completeness: PoCCompleteness): string {
  if (completeness === "executable") return t("Executable");
  if (completeness === "partial") return t("Partial");
  return t("Narrative only");
}

function completenessBadgeClass(completeness: PoCCompleteness): string | undefined {
  if (completeness === "executable") {
    return "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400";
  }
  return undefined;
}

function verdictLabel(verdict: VerifyReplayVerdict): string {
  if (verdict === "reproduced") return t("Still reproducible");
  if (verdict === "not_reproduced") return t("Not reproduced");
  return t("Inconclusive");
}

function verdictBadgeClass(verdict: VerifyReplayVerdict): string | undefined {
  if (verdict === "not_reproduced") {
    return "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400";
  }
  if (verdict === "inconclusive") {
    return "border-amber-500/50 text-amber-700 dark:text-amber-400";
  }
  return undefined;
}

function verdictContainerClass(verdict: VerifyReplayVerdict): string {
  if (verdict === "reproduced") return "border-destructive/40 bg-destructive/5";
  if (verdict === "not_reproduced") return "border-emerald-500/40 bg-emerald-500/5";
  return "border-amber-500/40 bg-amber-500/5";
}

function formatStepTime(ts: string): string {
  const date = new Date(ts);
  return Number.isNaN(date.getTime()) ? ts : date.toLocaleString(intlLocale);
}

function keyedItems(items: string[], prefix: string): Array<{ key: string; value: string }> {
  const seen = new Map<string, number>();
  return items.map((value) => {
    const count = (seen.get(value) ?? 0) + 1;
    seen.set(value, count);
    return { key: `${prefix}:${value}:${count}`, value };
  });
}

function StepPreviewCard({ step }: { step: PoCStep }) {
  const target = formatPoCStepTarget(step);
  const expected = step.expected;
  return (
    <div className="flex min-w-0 flex-col gap-2 rounded-md border p-3 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge variant="outline">
          #{step.index + 1} · {step.role || t("Step")}
        </Badge>
        <Badge variant="secondary" className="font-mono">
          {step.method}
        </Badge>
        {step.mutating ? (
          <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-400">
            {t("Mutating")}
          </Badge>
        ) : null}
        {step.non_replayable ? <Badge variant="destructive">{t("Non-replayable")}</Badge> : null}
        {step.weak_assertion ? <Badge variant="outline">{t("Weak assertion")}</Badge> : null}
      </div>
      <div className="break-all font-mono text-xs">{target}</div>
      {step.note ? <p className="whitespace-pre-wrap text-muted-foreground">{step.note}</p> : null}
      {step.non_replayable && step.non_replayable_reasons?.length ? (
        <ul className="list-disc space-y-0.5 ps-4 text-destructive">
          {keyedItems(step.non_replayable_reasons, `${step.index}-nr`).map((item) => (
            <li key={item.key}>{item.value}</li>
          ))}
        </ul>
      ) : null}
      <div className="flex flex-wrap gap-1.5 text-muted-foreground">
        {expected.status_code !== undefined ? (
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono">
            {t("Expected HTTP {status}", { status: expected.status_code })}
          </span>
        ) : null}
        {expected.content_type_prefix ? (
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono">Content-Type: {expected.content_type_prefix}</span>
        ) : null}
        {expected.location_prefix ? (
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono">Location: {expected.location_prefix}</span>
        ) : null}
        {expected.min_response_bytes !== undefined && expected.min_response_bytes > 0 ? (
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono">
            {t("Min bytes: {bytes}", { bytes: expected.min_response_bytes })}
          </span>
        ) : null}
        {expected.body_contains?.length ? (
          <span className="rounded bg-muted px-1.5 py-0.5">
            {t("Body contains ({count})", { count: expected.body_contains.length })}
          </span>
        ) : null}
        {expected.body_not_contains?.length ? (
          <span className="rounded bg-muted px-1.5 py-0.5">
            {t("Body excludes ({count})", { count: expected.body_not_contains.length })}
          </span>
        ) : null}
      </div>
    </div>
  );
}

function StepEvalCard({ step }: { step: StepEvalResult }) {
  return (
    <div className="flex min-w-0 flex-col gap-2 rounded-md border bg-background p-3 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge variant={step.passed ? "secondary" : "destructive"} className="gap-1">
          {step.passed ? <CheckCircle2Icon className="size-3" /> : <XCircleIcon className="size-3" />}
          {step.passed ? t("Passed") : t("Failed")}
        </Badge>
        <Badge variant="outline">
          #{step.index + 1} · {step.role || t("Step")}
        </Badge>
        <Badge variant="secondary" className="font-mono">
          {step.method}
        </Badge>
        {step.weak_assertion ? <Badge variant="outline">{t("Weak assertion")}</Badge> : null}
        <span className="ms-auto text-muted-foreground tabular-nums">{t("{ms} ms", { ms: step.latency_ms })}</span>
      </div>
      <div className="break-all font-mono text-xs">{step.path}</div>
      <div className="flex flex-wrap gap-x-3 gap-y-1 text-muted-foreground">
        {step.expected_status !== undefined || step.observed_status !== undefined ? (
          <span className="tabular-nums">
            {t("Status: expected {expected}, observed {observed}", {
              expected: step.expected_status ?? "—",
              observed: step.observed_status ?? "—",
            })}
          </span>
        ) : null}
        <span className="tabular-nums">
          {t("Response bytes: {bytes}", { bytes: step.observed_bytes })}
          {step.expected_min_bytes !== undefined && step.expected_min_bytes > 0
            ? ` (${t("min {bytes}", { bytes: step.expected_min_bytes })})`
            : ""}
        </span>
        {step.expected_content_type ? (
          <span className="break-all font-mono">
            {t("Content-Type: {observed}", {
              observed: step.observed_content_type ? step.observed_content_type : "—",
            })}
          </span>
        ) : null}
        {step.expected_location_prefix ? (
          <span>
            {step.observed_location_matched ? t("Location matched") : t("Location mismatch")} (
            <code className="break-all">{step.expected_location_prefix}</code>)
          </span>
        ) : null}
      </div>
      {step.matched_markers?.length ? (
        <div className="flex flex-wrap items-center gap-1">
          <span className="text-muted-foreground">{t("Matched markers:")}</span>
          {keyedItems(step.matched_markers, `${step.index}-m`).map((item) => (
            <code
              key={item.key}
              className="break-all rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-700 dark:text-emerald-400"
            >
              {item.value}
            </code>
          ))}
        </div>
      ) : null}
      {step.missing_markers?.length ? (
        <div className="flex flex-wrap items-center gap-1">
          <span className="text-muted-foreground">{t("Missing markers:")}</span>
          {keyedItems(step.missing_markers, `${step.index}-miss`).map((item) => (
            <code key={item.key} className="break-all rounded bg-destructive/15 px-1.5 py-0.5 text-destructive">
              {item.value}
            </code>
          ))}
        </div>
      ) : null}
      {step.forbidden_markers_found?.length ? (
        <div className="flex flex-wrap items-center gap-1">
          <span className="text-muted-foreground">{t("Forbidden markers found:")}</span>
          {keyedItems(step.forbidden_markers_found, `${step.index}-forb`).map((item) => (
            <code key={item.key} className="break-all rounded bg-destructive/15 px-1.5 py-0.5 text-destructive">
              {item.value}
            </code>
          ))}
        </div>
      ) : null}
      {step.failure_reasons?.length ? (
        <ul className="list-disc space-y-0.5 ps-4 text-destructive">
          {keyedItems(step.failure_reasons, `${step.index}-fail`).map((item) => (
            <li key={item.key}>{item.value}</li>
          ))}
        </ul>
      ) : null}
      {step.error ? <p className="whitespace-pre-wrap break-words text-destructive">{step.error}</p> : null}
    </div>
  );
}

// Mounted only while open so parameterized credential inputs live strictly in
// ephemeral component state and are zeroed immediately on close or unmount.
function VerifyReplayDialog({
  findingId,
  contextTaskId,
  bundle,
  onClose,
  onVerified,
}: {
  findingId: string;
  contextTaskId?: string;
  bundle: PoCBundle;
  onClose: () => void;
  onVerified: (result: VerifyReplayResponse) => void;
}) {
  const summary = React.useMemo(() => summarizePoCBundle(bundle), [bundle]);
  const params = bundle.parameters ?? [];
  const allowMutatingId = React.useId();
  const timeoutId = React.useId();
  const paramBaseId = React.useId();

  const [allowMutating, setAllowMutating] = React.useState(false);
  const [timeoutInput, setTimeoutInput] = React.useState(String(POC_DEFAULT_TIMEOUT_SECONDS));
  const [paramValues, setParamValues] = React.useState<Record<string, string>>({});
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState("");
  const submitLock = React.useRef(false);

  React.useEffect(() => {
    return () => {
      setParamValues({});
    };
  }, []);

  const closeAndClear = React.useCallback(() => {
    if (submitLock.current) return;
    setParamValues({});
    setError("");
    onClose();
  }, [onClose]);

  async function runVerification() {
    if (submitLock.current) return;
    setError("");
    if (summary.hasMutating && !allowMutating) {
      setError(t("Confirm that mutating HTTP steps are allowed before running replay."));
      return;
    }
    const parsedTimeout = parsePoCTimeoutInput(timeoutInput);
    if (parsedTimeout === null) {
      setError(
        t("Timeout must be an integer between {min} and {max} seconds.", {
          min: POC_MIN_TIMEOUT_SECONDS,
          max: POC_MAX_TIMEOUT_SECONDS,
        }),
      );
      return;
    }
    const { request, missingRequired, invalidParamNames } = buildVerifyReplayRequest({
      allowMutating,
      timeoutSeconds: parsedTimeout,
      paramValues,
      parameters: params,
    });
    if (missingRequired.length > 0) {
      setError(t("Fill in required parameters: {names}", { names: missingRequired.join(", ") }));
      return;
    }
    if (invalidParamNames.length > 0) {
      setError(t("Invalid parameter names: {names}", { names: invalidParamNames.join(", ") }));
      return;
    }
    submitLock.current = true;
    setSubmitting(true);
    try {
      const response = await api.verifyFindingReplay(findingId, request, contextTaskId);
      setParamValues({});
      onVerified(response);
      onClose();
      toast.success(t("Verification finished: {verdict}", { verdict: verdictLabel(response.verdict) }));
    } catch (e) {
      const msg = e instanceof Error ? e.message : t("Verification failed");
      setError(msg);
      toast.error(t("Verification failed: {error}", { error: msg }));
    } finally {
      submitLock.current = false;
      setSubmitting(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && closeAndClear()}>
      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("Verify fix via deterministic replay")}</DialogTitle>
          <DialogDescription className="break-words">
            {t(
              "Replays the recorded PoC HTTP steps directly against the target and evaluates each step's expected assertions without invoking an LLM.",
            )}
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          {summary.hasMutating ? (
            <Alert className="border-amber-500/40 bg-amber-500/5">
              <ShieldAlertIcon className="text-amber-700 dark:text-amber-400" />
              <AlertTitle>{t("Mutating requests detected")}</AlertTitle>
              <AlertDescription className="flex flex-col gap-2 text-foreground">
                <span>
                  {t(
                    "This bundle contains {count} mutating HTTP step(s) that may modify target state. Opt in explicitly before sending.",
                    { count: summary.mutatingStepCount },
                  )}
                </span>
                <div className="flex items-start gap-2 pt-1">
                  <Checkbox
                    id={allowMutatingId}
                    checked={allowMutating}
                    disabled={submitting}
                    onCheckedChange={(checked) => setAllowMutating(checked === true)}
                  />
                  <Label htmlFor={allowMutatingId} className="cursor-pointer font-medium text-xs leading-5">
                    {t("Allow mutating HTTP steps during replay")}
                  </Label>
                </div>
              </AlertDescription>
            </Alert>
          ) : null}

          {params.length > 0 ? (
            <div className="flex flex-col gap-3 rounded-lg border p-3">
              <div className="flex flex-col gap-0.5">
                <span className="font-medium text-sm">{t("Runtime parameters")}</span>
                <span className="text-muted-foreground text-xs">
                  {t("Parameter values stay in memory only and are cleared when this dialog closes.")}
                </span>
              </div>
              {params.map((param) => {
                const inputId = `${paramBaseId}-${param.name}`;
                return (
                  <Field key={param.name} data-disabled={submitting}>
                    <FieldLabel htmlFor={inputId} className="flex flex-wrap items-center gap-1.5">
                      <code className="break-all font-mono text-xs">{param.name}</code>
                      <Badge variant={param.required ? "secondary" : "outline"} className="text-[11px]">
                        {param.required ? t("Required") : t("Optional")}
                      </Badge>
                    </FieldLabel>
                    <Input
                      id={inputId}
                      type="password"
                      autoComplete="off"
                      spellCheck={false}
                      disabled={submitting}
                      value={paramValues[param.name] ?? ""}
                      onChange={(e) => {
                        const next = e.target.value;
                        setParamValues((prev) => ({ ...prev, [param.name]: next }));
                      }}
                      placeholder={param.header_name || param.field_name || param.kind}
                    />
                    {param.description ? <FieldDescription>{param.description}</FieldDescription> : null}
                  </Field>
                );
              })}
            </div>
          ) : null}

          <Field data-disabled={submitting}>
            <FieldLabel htmlFor={timeoutId}>{t("Timeout (seconds)")}</FieldLabel>
            <Input
              id={timeoutId}
              type="number"
              inputMode="numeric"
              min={POC_MIN_TIMEOUT_SECONDS}
              max={POC_MAX_TIMEOUT_SECONDS}
              disabled={submitting}
              value={timeoutInput}
              onChange={(e) => setTimeoutInput(e.target.value)}
            />
            <FieldDescription>
              {t("Per-step HTTP timeout between {min} and {max} seconds (default {def}).", {
                min: POC_MIN_TIMEOUT_SECONDS,
                max: POC_MAX_TIMEOUT_SECONDS,
                def: POC_DEFAULT_TIMEOUT_SECONDS,
              })}
            </FieldDescription>
          </Field>

          {error ? (
            <Alert variant="destructive">
              <AlertDescription className="break-words">{error}</AlertDescription>
            </Alert>
          ) : null}
        </FieldGroup>
        <DialogFooter>
          <Button type="button" variant="outline" disabled={submitting} onClick={closeAndClear}>
            {t("Cancel")}
          </Button>
          <Button
            type="button"
            disabled={submitting || (summary.hasMutating && !allowMutating)}
            onClick={() => void runVerification()}
          >
            {submitting ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
            {submitting ? t("Verifying…") : t("Run verification")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function FindingPoCPanel({
  findingId,
  contextTaskId,
  readOnly = false,
}: {
  findingId: string;
  contextTaskId?: string;
  readOnly?: boolean;
}) {
  return (
    <FindingPoCPanelInner
      key={JSON.stringify([findingId, contextTaskId ?? ""])}
      findingId={findingId}
      contextTaskId={contextTaskId}
      readOnly={readOnly}
    />
  );
}

function FindingPoCPanelInner({
  findingId,
  contextTaskId,
  readOnly = false,
}: {
  findingId: string;
  contextTaskId?: string;
  readOnly?: boolean;
}) {
  const [previewOpen, setPreviewOpen] = React.useState(false);
  const [verifyOpen, setVerifyOpen] = React.useState(false);
  const [downloading, setDownloading] = React.useState<PoCDownloadFormat | null>(null);
  const [latestResult, setLatestResult] = React.useState<VerifyReplayResponse | null>(null);

  const pocKey = React.useMemo(() => queryKeys.findingPoCBundle(findingId, contextTaskId), [findingId, contextTaskId]);
  const pocQuery = useQuery({
    queryKey: pocKey,
    queryFn: () => api.findingPoCBundle(findingId, contextTaskId),
    enabled: Boolean(findingId),
    retry: (failureCount, err) =>
      !(err instanceof ApiError && (err.status === 404 || err.status === 501)) && failureCount < 1,
    ...OPENED_RECORD,
  });

  const data = pocQuery.data ?? null;
  const bundle = data?.bundle ?? null;
  const summary = React.useMemo(() => (bundle ? summarizePoCBundle(bundle) : null), [bundle]);
  const unavailable =
    pocQuery.isError &&
    pocQuery.error instanceof ApiError &&
    (pocQuery.error.status === 404 || pocQuery.error.status === 501);
  const errorMessage = pocQuery.isError && !unavailable ? pocQuery.error.message : "";

  async function handleDownload(format: PoCDownloadFormat) {
    if (downloading !== null) return;
    setDownloading(format);
    try {
      const { filename } = await api.downloadFindingPoC(findingId, format, contextTaskId);
      toast.success(t("Downloaded {filename}", { filename }));
    } catch (e) {
      toast.error(t("Download failed: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setDownloading(null);
    }
  }

  return (
    <Card className="min-w-0">
      <CardHeader className="flex flex-col gap-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 flex-col gap-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="flex items-center gap-2">
                <FlaskConicalIcon className="size-4 text-primary" />
                {t("Proof-of-Concept bundle")}
              </CardTitle>
              {bundle ? (
                <Badge
                  variant={pocCompletenessVariant(bundle.completeness)}
                  className={completenessBadgeClass(bundle.completeness)}
                >
                  {completenessLabel(bundle.completeness)}
                </Badge>
              ) : null}
              {summary?.hasMutating ? (
                <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-400">
                  {t("Mutating steps")}
                </Badge>
              ) : null}
            </div>
            <CardDescription>
              {t(
                "Export standalone reproduction scripts or replay recorded HTTP steps deterministically to verify a fix.",
              )}
            </CardDescription>
            {bundle && summary ? (
              <div className="flex flex-wrap items-center gap-2 pt-0.5 text-muted-foreground text-xs">
                <span className="tabular-nums">{t("{count} steps", { count: summary.stepCount })}</span>
                {summary.nonReplayableStepCount > 0 ? (
                  <span className="tabular-nums">
                    · {t("{count} replayable", { count: summary.replayableStepCount })}
                  </span>
                ) : null}
                {bundle.target_origin ? (
                  <code className="max-w-full break-all rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                    {bundle.target_origin}
                  </code>
                ) : null}
              </div>
            ) : null}
          </div>

          {data && bundle && summary ? (
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-label={t("Download Python PoC script")}
                disabled={downloading !== null || !data.repro_py}
                onClick={() => void handleDownload("python")}
              >
                {downloading === "python" ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <DownloadIcon data-icon="inline-start" />
                )}
                {t("Download .py")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-label={t("Download shell PoC script")}
                disabled={downloading !== null || !data.repro_sh}
                onClick={() => void handleDownload("shell")}
              >
                {downloading === "shell" ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <DownloadIcon data-icon="inline-start" />
                )}
                {t("Download .sh")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-label={t("Download PoC ZIP archive")}
                disabled={downloading !== null}
                onClick={() => void handleDownload("zip")}
              >
                {downloading === "zip" ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <DownloadIcon data-icon="inline-start" />
                )}
                {t("Download .zip")}
              </Button>
              {!readOnly ? (
                <Button
                  type="button"
                  size="sm"
                  disabled={!summary.canVerifyReplay}
                  title={
                    !summary.canVerifyReplay
                      ? t("Deterministic replay requires at least one replayable HTTP step.")
                      : undefined
                  }
                  onClick={() => setVerifyOpen(true)}
                >
                  <PlayIcon data-icon="inline-start" />
                  {t("Verify fix")}
                </Button>
              ) : null}
            </div>
          ) : null}
        </div>
      </CardHeader>

      <CardContent className="flex min-w-0 flex-col gap-3">
        {pocQuery.isPending ? <Skeleton className="h-24 w-full" /> : null}

        {unavailable ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("PoC bundle unavailable")}</EmptyTitle>
              <EmptyDescription>{t("This server does not expose a PoC bundle for this finding yet.")}</EmptyDescription>
            </EmptyHeader>
            <Button type="button" variant="outline" size="sm" onClick={() => void pocQuery.refetch()}>
              {t("Retry")}
            </Button>
          </Empty>
        ) : null}

        {errorMessage ? (
          <Alert variant="destructive">
            <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
              <span className="break-words">{t("Failed to load PoC bundle: {error}", { error: errorMessage })}</span>
              <Button type="button" variant="outline" size="sm" onClick={() => void pocQuery.refetch()}>
                {t("Retry")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}

        {bundle?.warnings?.length ? (
          <Alert className="border-amber-500/40 bg-amber-500/5">
            <TriangleAlertIcon className="text-amber-700 dark:text-amber-400" />
            <AlertTitle>{t("Bundle warnings")}</AlertTitle>
            <AlertDescription className="text-foreground">
              <ul className="list-disc space-y-1 ps-4">
                {keyedItems(bundle.warnings, "warn").map((item) => (
                  <li key={item.key} className="break-words">
                    {item.value}
                  </li>
                ))}
              </ul>
            </AlertDescription>
          </Alert>
        ) : null}

        {data && bundle && summary && summary.stepCount === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No replayable PoC steps")}</EmptyTitle>
              <EmptyDescription>
                {t(
                  "Link HTTP traffic evidence to generate executable reproduction scripts and 1-click fix verification.",
                )}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : null}

        {latestResult ? (
          <div
            className={cn(
              "flex min-w-0 flex-col gap-3 rounded-lg border p-3",
              verdictContainerClass(latestResult.verdict),
            )}
          >
            <div className="flex flex-wrap items-center gap-2">
              <Badge
                variant={verifyVerdictVariant(latestResult.verdict)}
                className={verdictBadgeClass(latestResult.verdict)}
              >
                {verdictLabel(latestResult.verdict)}
              </Badge>
              <span className="text-muted-foreground text-xs tabular-nums">
                {t("{ms} ms", { ms: latestResult.duration_ms })}
              </span>
              {latestResult.verified_at ? (
                <span className="text-muted-foreground text-xs tabular-nums">
                  · {formatStepTime(latestResult.verified_at)}
                </span>
              ) : null}
            </div>
            {latestResult.summary ? (
              <p className="whitespace-pre-wrap break-words text-sm">{latestResult.summary}</p>
            ) : null}
            {latestResult.partial_traffic_sent ? (
              <Alert className="border-amber-500/40 bg-amber-500/10">
                <TriangleAlertIcon className="text-amber-700 dark:text-amber-400" />
                <AlertDescription className="text-foreground">
                  {t("Partial traffic was sent before verification stopped.")}
                </AlertDescription>
              </Alert>
            ) : null}
            {latestResult.steps.length > 0 ? (
              <div className="flex min-w-0 flex-col gap-2">
                {latestResult.steps.map((step) => (
                  <StepEvalCard key={`${step.binding_id}-${step.index}`} step={step} />
                ))}
              </div>
            ) : null}
          </div>
        ) : null}

        {data && bundle && summary && (summary.stepCount > 0 || data.repro_py || data.repro_sh) ? (
          <Collapsible open={previewOpen} onOpenChange={setPreviewOpen} className="min-w-0">
            <CollapsibleTrigger asChild>
              <Button type="button" variant="ghost" size="sm" className="-ms-2">
                <ChevronDownIcon className={cn("transition-transform", previewOpen && "rotate-180")} />
                {previewOpen ? t("Hide preview") : t("Preview PoC")}
              </Button>
            </CollapsibleTrigger>
            <CollapsibleContent className="mt-2 min-w-0">
              <Tabs defaultValue={data.repro_py ? "python" : "steps"} className="min-w-0 gap-3">
                <TabsList className="max-w-full flex-wrap">
                  <TabsTrigger value="python">repro.py</TabsTrigger>
                  <TabsTrigger value="shell">repro.sh</TabsTrigger>
                  <TabsTrigger value="steps">{t("Steps ({count})", { count: summary.stepCount })}</TabsTrigger>
                </TabsList>
                <TabsContent value="python" className="min-w-0 space-y-2">
                  <div className="flex justify-end">
                    <CopyButton
                      text={data.repro_py}
                      size="xs"
                      label={t("Copy script")}
                      successMessage={t("Python PoC copied")}
                    />
                  </div>
                  <pre className="max-h-80 overflow-auto rounded-lg border bg-muted/50 p-3 font-mono text-xs leading-5">
                    {data.repro_py || t("No Python script generated.")}
                  </pre>
                </TabsContent>
                <TabsContent value="shell" className="min-w-0 space-y-2">
                  <div className="flex justify-end">
                    <CopyButton
                      text={data.repro_sh}
                      size="xs"
                      label={t("Copy script")}
                      successMessage={t("Shell PoC copied")}
                    />
                  </div>
                  <pre className="max-h-80 overflow-auto rounded-lg border bg-muted/50 p-3 font-mono text-xs leading-5">
                    {data.repro_sh || t("No shell script generated.")}
                  </pre>
                </TabsContent>
                <TabsContent value="steps" className="min-w-0 space-y-2">
                  {bundle.steps.length > 0 ? (
                    bundle.steps.map((step) => <StepPreviewCard key={`${step.binding_id}-${step.index}`} step={step} />)
                  ) : (
                    <p className="text-muted-foreground text-sm">{t("No replayable PoC steps")}</p>
                  )}
                </TabsContent>
              </Tabs>
            </CollapsibleContent>
          </Collapsible>
        ) : null}
      </CardContent>

      {verifyOpen && bundle ? (
        <VerifyReplayDialog
          key={`${findingId}:${contextTaskId ?? ""}`}
          findingId={findingId}
          contextTaskId={contextTaskId}
          bundle={bundle}
          onClose={() => setVerifyOpen(false)}
          onVerified={(result) => setLatestResult(result)}
        />
      ) : null}
    </Card>
  );
}
