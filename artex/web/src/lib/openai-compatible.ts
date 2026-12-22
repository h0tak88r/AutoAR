// Helpers for the "Custom OpenAI-compatible" preset in the model profile form
// (System -> LLM). The preset is UI-only: it selects the existing `openai`
// format and shows the expected base-URL shape, so nothing about it is stored
// and no wire format or schema changes. Because it is not stored, reopening a
// saved profile re-derives it from the saved base URL.

/** Value of the preset entry in the format selector. Never sent to the API. */
export const OPENAI_COMPATIBLE_PRESET = "openai-compatible";

/**
 * Base-URL shape shown as a placeholder for the preset. Deliberately a shape and
 * not a vendor endpoint: no vendor name, no baked host, nothing prefilled into
 * the value.
 */
export const OPENAI_COMPATIBLE_BASE_PLACEHOLDER = "https://<host>/v1";

/**
 * The endpoint the OpenAI SDK resolves against when a profile saves no base URL.
 * An `openai` profile with an empty base URL keeps that behaviour, which is why
 * the preset fills a placeholder rather than a value.
 */
export const PUBLIC_OPENAI_HOST = "api.openai.com";

/**
 * isCustomOpenAIBaseURL reports whether raw addresses something other than
 * OpenAI's public endpoint.
 *
 * An empty value is not custom: it is the documented fallback to the public
 * endpoint. A non-empty value that does not parse as a URL is treated as custom,
 * since it is certainly not the public endpoint — the form should then show the
 * preset's hint rather than hide it behind a parse failure.
 */
export function isCustomOpenAIBaseURL(raw: string | null | undefined): boolean {
  const s = (raw ?? "").trim();
  if (s === "") return false;
  let host: string;
  try {
    host = new URL(s).hostname.toLowerCase();
  } catch {
    return true;
  }
  return host !== PUBLIC_OPENAI_HOST;
}

/**
 * openAICompatiblePresetSelected reports whether a saved profile should reopen
 * with the preset selected: the `openai` format pointed at a custom host. Any
 * other format, and the public endpoint, show their own format entry.
 */
export function openAICompatiblePresetSelected(
  format: string | null | undefined,
  baseURL: string | null | undefined,
): boolean {
  return format === "openai" && isCustomOpenAIBaseURL(baseURL);
}

/**
 * openAICompatiblePresetMissingBaseURL reports whether the Custom
 * OpenAI-compatible preset is selected with no base URL. The preset exists to
 * reach a self-hosted endpoint, so an empty base URL would silently fall back
 * to the public OpenAI endpoint; the form rejects that save. The plain `openai`
 * format keeps the fallback and is not covered here.
 */
export function openAICompatiblePresetMissingBaseURL(
  presetSelected: boolean,
  baseURL: string | null | undefined,
): boolean {
  return presetSelected && (baseURL ?? "").trim() === "";
}
