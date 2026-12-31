import type { CoverageFrontierReport, CoverageProfile, FactObservationScope, FrontierKey } from "@/lib/types";

export const COVERAGE_PROFILES: Record<CoverageProfile, { riskClasses: readonly string[] }> = {
  web_api: {
    riskClasses: ["route_discovery", "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig"],
  },
  auth_access: {
    riskClasses: ["authn_bypass", "session_mgmt", "idor_bola", "privilege_escalation", "csrf_cors"],
  },
  recon_surface: {
    riskClasses: ["subdomain_asset", "port_service", "route_discovery", "js_static_secrets", "misconfig"],
  },
  android_apk: {
    riskClasses: [
      "exported_component",
      "deeplink",
      "provider_access",
      "insecure_config",
      "hardcoded_secret",
      "insecure_logging",
      "insecure_storage",
      "weak_crypto",
      "webview",
      "native_code",
      "route_discovery",
      "authn_authz",
      "idor_bola",
      "injection",
      "ssrf",
      "business_logic",
      "misconfig",
    ],
  },
};

export const MAX_WAIVER_REASON_LEN = 500;

export type ParsedFactScope = {
  scope: FactObservationScope | null;
  warning: string | null;
};

/**
 * Safely extracts `observation_scope` and `scope_warning` from a serialized fact node payload.
 * Never throws on malformed or non-JSON payloads.
 */
export function parseFactScope(payload?: string): ParsedFactScope {
  if (!payload?.trim()) return { scope: null, warning: null };
  let parsed: unknown;
  try {
    parsed = JSON.parse(payload);
  } catch {
    return { scope: null, warning: null };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { scope: null, warning: null };
  }
  const obj = parsed as Record<string, unknown>;
  const rawWarning = obj.scope_warning;
  const explicitWarning = typeof rawWarning === "string" && rawWarning.trim() ? rawWarning.trim() : null;
  const outcome = typeof obj.outcome === "string" ? obj.outcome.trim().toLowerCase() : "";

  const rawScope = obj.observation_scope;
  let scope: FactObservationScope | null = null;
  if (rawScope && typeof rawScope === "object" && !Array.isArray(rawScope)) {
    const s = rawScope as Record<string, unknown>;
    const candidate: FactObservationScope = {};
    if (typeof s.host === "string" && s.host.trim()) candidate.host = s.host.trim();
    if (typeof s.path === "string" && s.path.trim()) candidate.path = s.path.trim();
    if (typeof s.method === "string" && s.method.trim()) candidate.method = s.method.trim().toUpperCase();
    if (typeof s.actor === "string" && s.actor.trim()) candidate.actor = s.actor.trim();
    if (
      typeof s.status_code === "number" &&
      Number.isInteger(s.status_code) &&
      s.status_code >= 100 &&
      s.status_code <= 599
    ) {
      candidate.status_code = s.status_code;
    }
    if (Array.isArray(s.untested_dimensions)) {
      const dims = s.untested_dimensions
        .filter((d): d is string => typeof d === "string" && d.trim().length > 0)
        .map((d) => d.trim());
      if (dims.length > 0) candidate.untested_dimensions = dims;
    }
    const hasAny =
      candidate.host !== undefined ||
      candidate.path !== undefined ||
      candidate.method !== undefined ||
      candidate.actor !== undefined ||
      candidate.status_code !== undefined ||
      Boolean(candidate.untested_dimensions?.length);
    if (hasAny) scope = candidate;
  }

  let warning = explicitWarning;
  if (!warning && outcome === "negative") {
    const hasActor = Boolean(scope?.actor);
    const hasMethod = Boolean(scope?.method);
    if (!hasActor && !hasMethod) {
      warning = "unscoped_negative: actor and method not recorded (other identities/methods remain untested)";
    } else if (!hasActor) {
      warning = "unscoped_negative: actor not recorded (other identities/roles remain untested)";
    } else if (!hasMethod) {
      warning = "unscoped_negative: method not recorded (other methods remain untested)";
    }
  }
  return { scope, warning };
}

/**
 * Formats concise chips summarizing an observation scope for display on fact rows.
 */
export function formatFactScopeChips(scope: FactObservationScope): string[] {
  const chips: string[] = [];
  const target = [scope.method, scope.host && scope.path ? `${scope.host}${scope.path}` : (scope.path ?? scope.host)]
    .filter(Boolean)
    .join(" ");
  if (target) chips.push(target);
  if (scope.actor) chips.push(`actor=${scope.actor}`);
  if (scope.status_code !== undefined) chips.push(`HTTP ${scope.status_code}`);
  if (scope.untested_dimensions && scope.untested_dimensions.length > 0) {
    chips.push(`untested: ${scope.untested_dimensions.join(", ")}`);
  }
  return chips;
}

/** Whole percentage of done/total; 100 only when nothing is left, null when total is 0. */
export function coveragePct(done: number, total: number): number | null {
  if (total <= 0) return null;
  if (done >= total) return 100;
  return Math.min(99, Math.max(0, Math.round((done / total) * 100)));
}

/**
 * Returns closed percentage (0..100) for a coverage frontier report, or null when total_count is 0.
 */
export function frontierProgressPct(report: Pick<CoverageFrontierReport, "open_count" | "total_count">): number | null {
  return coveragePct(report.total_count - report.open_count, report.total_count);
}

/**
 * Reports whether an operator waiver reason satisfies backend bounds (non-empty, <= 500 runes).
 */
export function canSubmitWaiver(reason: string): boolean {
  const trimmed = reason.trim();
  return trimmed.length > 0 && Array.from(trimmed).length <= MAX_WAIVER_REASON_LEN;
}

/**
 * Builds a stable React key for a frontier cell including surface, risk_area, actor, and vector.
 */
export function frontierCellKey(cell: FrontierKey): string {
  return `${cell.surface}|${cell.risk_area}|${cell.actor ?? ""}|${cell.vector ?? ""}`;
}

/**
 * Compares two frontier keys across surface, risk_area, actor, and vector.
 */
export function isSameFrontierKey(a: FrontierKey | null | undefined, b: FrontierKey | null | undefined): boolean {
  if (!a || !b) return false;
  return (
    a.surface === b.surface &&
    a.risk_area === b.risk_area &&
    (a.actor ?? "") === (b.actor ?? "") &&
    (a.vector ?? "") === (b.vector ?? "")
  );
}

/**
 * Extracts the canonical waiver key payload (including optional vector and actor) for a frontier cell.
 */
export function frontierWaiveKey(cell: FrontierKey): FrontierKey {
  return {
    surface: cell.surface,
    risk_area: cell.risk_area,
    vector: cell.vector,
    actor: cell.actor,
  };
}
