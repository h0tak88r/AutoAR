// Pure helpers for proof-carrying PoC bundles and deterministic replay verification (#2597).
import type {
  PoCBundle,
  PoCCompleteness,
  PoCParam,
  PoCStep,
  VerifyReplayRequest,
  VerifyReplayVerdict,
} from "@/lib/types";

export type PoCDownloadFormat = "python" | "shell" | "zip";
export type PoCBundleFormat = "json" | PoCDownloadFormat;

export const POC_PARAM_NAME_PATTERN = /^ARTEX_POC_[A-Z0-9_]+$/;
export const POC_DEFAULT_TIMEOUT_SECONDS = 15;
export const POC_MIN_TIMEOUT_SECONDS = 1;
export const POC_MAX_TIMEOUT_SECONDS = 60;

export function isValidPoCParamName(name: string): boolean {
  return POC_PARAM_NAME_PATTERN.test(name);
}

export function findingPoCBundlePath(
  id: string | number,
  format: PoCBundleFormat = "json",
  contextTask?: string,
): string {
  const qs = new URLSearchParams({ format });
  if (contextTask?.trim()) qs.set("context_task", contextTask.trim());
  return `/exploration/findings/${encodeURIComponent(String(id))}/poc-bundle?${qs.toString()}`;
}

export function findingVerifyReplayPath(id: string | number, contextTask?: string): string {
  const base = `/exploration/findings/${encodeURIComponent(String(id))}/verify-replay`;
  if (!contextTask?.trim()) return base;
  return `${base}?context_task=${encodeURIComponent(contextTask.trim())}`;
}

function sanitizeFilenameToken(raw: string): string {
  const cleaned = raw.replaceAll(/[^A-Za-z0-9._-]/g, "_").replaceAll(/^[._]+|[._]+$/g, "");
  return cleaned || "finding";
}

function sanitizeHeaderFilename(raw: string): string | null {
  const base = raw.split(/[\\/]/).pop()?.trim() ?? "";
  if (!base || base === "." || base === ".." || /[\r\n\0]/.test(base)) return null;
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(base)) return null;
  return base;
}

export function defaultPoCFilename(id: string | number, format: PoCDownloadFormat): string {
  const safeId = sanitizeFilenameToken(String(id));
  if (format === "python") return `finding-${safeId}-repro.py`;
  if (format === "shell") return `finding-${safeId}-repro.sh`;
  return `finding-${safeId}-poc.zip`;
}

export function pocDownloadFilename(
  id: string | number,
  format: PoCDownloadFormat,
  contentDisposition?: string | null,
): string {
  if (contentDisposition) {
    const quoted = /filename="([^"]+)"/i.exec(contentDisposition);
    const bare = !quoted ? /filename=([^;\s]+)/i.exec(contentDisposition) : null;
    const candidate = quoted?.[1] ?? bare?.[1];
    const safe = candidate ? sanitizeHeaderFilename(candidate) : null;
    if (safe) return safe;
  }
  return defaultPoCFilename(id, format);
}

export interface PoCBundleSummary {
  stepCount: number;
  replayableStepCount: number;
  nonReplayableStepCount: number;
  mutatingStepCount: number;
  hasMutating: boolean;
  hasWeakAssertions: boolean;
  requiredParams: PoCParam[];
  optionalParams: PoCParam[];
  canVerifyReplay: boolean;
}

export function summarizePoCBundle(bundle: Pick<PoCBundle, "completeness" | "steps" | "parameters">): PoCBundleSummary {
  const steps = Array.isArray(bundle.steps) ? bundle.steps : [];
  const params = Array.isArray(bundle.parameters) ? bundle.parameters : [];
  let replayableStepCount = 0;
  let nonReplayableStepCount = 0;
  let mutatingStepCount = 0;
  let hasWeakAssertions = false;
  for (const step of steps) {
    if (step.non_replayable) nonReplayableStepCount++;
    else replayableStepCount++;
    if (step.mutating) mutatingStepCount++;
    if (step.weak_assertion) hasWeakAssertions = true;
  }
  const requiredParams = params.filter((p) => p.required);
  const optionalParams = params.filter((p) => !p.required);
  return {
    stepCount: steps.length,
    replayableStepCount,
    nonReplayableStepCount,
    mutatingStepCount,
    hasMutating: mutatingStepCount > 0,
    hasWeakAssertions,
    requiredParams,
    optionalParams,
    canVerifyReplay: bundle.completeness !== "narrative_only" && replayableStepCount > 0,
  };
}

export function clampPoCTimeoutSeconds(value: number | string | undefined | null): number {
  if (value === undefined || value === null || value === "") return POC_DEFAULT_TIMEOUT_SECONDS;
  const parsed = typeof value === "number" ? Math.trunc(value) : Number.parseInt(String(value).trim(), 10);
  if (!Number.isFinite(parsed)) return POC_DEFAULT_TIMEOUT_SECONDS;
  return Math.min(POC_MAX_TIMEOUT_SECONDS, Math.max(POC_MIN_TIMEOUT_SECONDS, parsed));
}

export function parsePoCTimeoutInput(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return POC_DEFAULT_TIMEOUT_SECONDS;
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < POC_MIN_TIMEOUT_SECONDS || parsed > POC_MAX_TIMEOUT_SECONDS) {
    return null;
  }
  return parsed;
}

export interface BuildVerifyReplayResult {
  request: VerifyReplayRequest;
  missingRequired: string[];
  invalidParamNames: string[];
}

export function buildVerifyReplayRequest(input: {
  allowMutating: boolean;
  timeoutSeconds?: number | string;
  paramValues?: Record<string, string>;
  parameters?: PoCParam[];
}): BuildVerifyReplayResult {
  const declared = input.parameters ?? [];
  const rawValues = input.paramValues ?? {};
  const missingRequired: string[] = [];
  const invalidParamNames: string[] = [];
  const params: Record<string, string> = {};

  for (const param of declared) {
    const val = rawValues[param.name] ?? "";
    if (param.required && !val.trim()) {
      missingRequired.push(param.name);
    }
  }

  for (const [name, value] of Object.entries(rawValues)) {
    if (!value) continue;
    if (!isValidPoCParamName(name)) {
      invalidParamNames.push(name);
      continue;
    }
    params[name] = value;
  }

  const request: VerifyReplayRequest = {
    allow_mutating: Boolean(input.allowMutating),
    timeout_seconds: clampPoCTimeoutSeconds(input.timeoutSeconds),
    ...(Object.keys(params).length > 0 ? { params } : {}),
  };

  return { request, missingRequired, invalidParamNames };
}

export function pocCompletenessVariant(completeness: PoCCompleteness): "default" | "secondary" | "outline" {
  if (completeness === "executable") return "default";
  if (completeness === "partial") return "secondary";
  return "outline";
}

export function verifyVerdictVariant(verdict: VerifyReplayVerdict): "destructive" | "secondary" | "outline" {
  if (verdict === "reproduced") return "destructive";
  if (verdict === "not_reproduced") return "secondary";
  return "outline";
}

export function formatPoCStepTarget(step: Pick<PoCStep, "raw_target" | "scheme" | "host" | "port" | "path">): string {
  if (step.raw_target?.trim()) return step.raw_target.trim();
  const scheme = step.scheme || "http";
  const host = step.host.includes(":") && !step.host.startsWith("[") ? `[${step.host}]` : step.host;
  const portSuffix = step.port && step.port > 0 ? `:${step.port}` : "";
  let path = "/";
  if (step.path) {
    path = step.path.startsWith("/") ? step.path : `/${step.path}`;
  }
  return host ? `${scheme}://${host}${portSuffix}${path}` : path;
}
