import type { ProxyPoolApplied, ProxyPoolEntry, Settings } from "@/lib/types";

// Pure helpers of the proxy pool card (#545). The server owns every rule;
// these only mirror its refusals so the card disables what would be refused.

/** The best-effort steps of an activation that failed, in the order they run. */
export function failedApplySteps(applied: ProxyPoolApplied | undefined): (keyof Omit<ProxyPoolApplied, "saved">)[] {
  if (!applied) return [];
  return (["recorder", "browser_sync", "agents"] as const).filter((step) => applied[step] === "failed");
}

/**
 * The server refuses to activate a disabled entry, or one with no address.
 * The active entry can be activated again (Reapply): the server writes its
 * address once more and reruns the apply steps, which retries a step that
 * failed.
 */
export function canActivate(e: ProxyPoolEntry): boolean {
  return e.enabled && e.address_set;
}

/**
 * A Reapply may go ahead only if the entry is still the active one in a
 * fresh read of the settings: activating it otherwise would switch away from
 * a route another session chose, not retry the current one.
 */
export function reapplyStillCurrent(id: number, fresh: Pick<Settings, "global_proxy_pool_entry">): boolean {
  return fresh.global_proxy_pool_entry?.id === id;
}

/** The server refuses to disable or delete the active entry. */
export function canDisableOrDelete(e: ProxyPoolEntry): boolean {
  return !e.active;
}

/**
 * The server answers a stored secret with a value starting with this prefix
 * (notify.MaskedPrefix), and treats any value sent back with it as keep.
 */
const MASKED_PREFIX = "__masked__";

export function isMasked(v: string): boolean {
  return v.trim().startsWith(MASKED_PREFIX);
}

/** The placeholder the server sends for a saved secret. */
export const maskedPlaceholder = MASKED_PREFIX;

/**
 * True for typed or pasted text that the server would read as "keep the
 * stored value" (it starts with the masked prefix) although it is not the
 * bare placeholder the page itself holds: Save would change nothing and Test
 * would check the old proxy. The placeholder is never shown in a field, so
 * this only catches a pasted placeholder.
 */
export function typedOverMask(v: string): boolean {
  const value = v.trim();
  return isMasked(value) && value !== MASKED_PREFIX;
}

/** True when a field that starts empty holds a masked-prefix value. */
export function holdsMask(v: string): boolean {
  return isMasked(v);
}

export type LastCheck = "never" | "ok" | "failed";

export function lastCheck(e: ProxyPoolEntry): LastCheck {
  if (e.last_check_ok === null || e.last_check_at === null) return "never";
  return e.last_check_ok ? "ok" : "failed";
}

/**
 * The PATCH body of an edit, or null when nothing changed. The address is
 * write-only: a blank or masked field keeps the stored one, so it is sent
 * only when the operator typed a new one.
 */
export function editPatch(
  e: ProxyPoolEntry,
  form: { label: string; address: string },
): { label?: string; address?: string } | null {
  const body: { label?: string; address?: string } = {};
  const label = form.label.trim();
  if (label !== e.label) body.label = label;
  const address = form.address.trim();
  if (address && !isMasked(address)) body.address = address;
  return Object.keys(body).length ? body : null;
}
