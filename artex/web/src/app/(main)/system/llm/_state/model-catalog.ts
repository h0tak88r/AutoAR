import type { LLMModelLimits } from "@/lib/types";

import type { ProfileForm } from "./profile-sheet.reducer";

export type ModelPreset = {
  name: string;
  id: string;
  format: "anthropic" | "openai-responses" | "compatible";
  // ARTEX stores decimal thousands and supports up to 1M tokens.
  contextK: number;
  maxOutput?: number;
  deprecated?: boolean;
  /** Optional official OpenAI-compatible base URL shown as a one-click suggestion; never auto-filled. */
  suggestedBaseUrl?: string;
};

// Versioned choices, not a list of endpoints. Provider aliases (e.g. deepseek-flash)
// can move. A model list from the configured endpoint takes precedence.
export const MODEL_CATALOG: readonly ModelPreset[] = [
  { name: "Claude Opus 5.5", id: "claude-opus-5-5", format: "anthropic", contextK: 1000, maxOutput: 128000 },
  { name: "Claude Sonnet 5.5", id: "claude-sonnet-5-5", format: "anthropic", contextK: 1000, maxOutput: 128000 },
  { name: "GPT-6.3 Astra", id: "gpt-6.3-astra", format: "openai-responses", contextK: 1000, maxOutput: 128000 },
  { name: "GPT-5.5", id: "gpt-5.5-2026-04-23", format: "openai-responses", contextK: 1000, maxOutput: 128000 },
  {
    name: "GPT-5.3 Codex",
    id: "gpt-5.3-codex",
    format: "openai-responses",
    contextK: 400,
    maxOutput: 128000,
    deprecated: true,
  },
  {
    name: "Gemini 4 Carbon",
    id: "gemini-4-carbon",
    format: "compatible",
    contextK: 1000,
    maxOutput: 65536,
    suggestedBaseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
  },
  {
    name: "Gemini 4 Neon",
    id: "gemini-4-neon",
    format: "compatible",
    contextK: 1000,
    maxOutput: 65536,
    suggestedBaseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
  },
  {
    name: "Kimi K3.1 Pro",
    id: "kimi-k3.1-pro",
    format: "compatible",
    contextK: 1000,
    suggestedBaseUrl: "https://api.moonshot.ai/v1",
  },
  {
    name: "DeepSeek V4.1 Flash",
    id: "deepseek-flash",
    format: "compatible",
    contextK: 1000,
    maxOutput: 393216,
    suggestedBaseUrl: "https://api.deepseek.com/v1",
  },
  {
    name: "DeepSeek V4 Pro",
    id: "deepseek-v4-pro",
    format: "compatible",
    contextK: 1000,
    maxOutput: 393216,
    suggestedBaseUrl: "https://api.deepseek.com/v1",
  },
  {
    name: "Qwen 3.6 Plus",
    id: "qwen3.6-plus",
    format: "compatible",
    contextK: 1000,
    maxOutput: 64000,
    suggestedBaseUrl: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
  },
  {
    name: "Grok 4.7",
    id: "grok-4.7",
    format: "compatible",
    contextK: 500,
    suggestedBaseUrl: "https://api.x.ai/v1",
  },
  {
    name: "Mistral Large 4",
    id: "mistral-large-4-0",
    format: "compatible",
    contextK: 1000,
    suggestedBaseUrl: "https://api.mistral.ai/v1",
  },
  {
    name: "GLM-5.1",
    id: "glm-5.1",
    format: "compatible",
    contextK: 200,
    maxOutput: 128000,
    suggestedBaseUrl: "https://api.z.ai/api/paas/v4",
  },
  {
    name: "MiniMax M4",
    id: "MiniMax-M4",
    format: "compatible",
    contextK: 1000,
    suggestedBaseUrl: "https://api.minimax.io/v1",
  },
];

export function contextLabel(k: number) {
  return k === 1000 ? "1M" : `${k}K`;
}

// A preset must not accidentally send a third-party key to the native API
// implied by a blank base URL. Explicit gateways keep their chosen protocol.
export function catalogNeedsBaseUrl({ catalogFormat, format }: Pick<ProfileForm, "catalogFormat" | "format">) {
  if (!catalogFormat || format === "ollama" || format === "bedrock-gateway") return false;
  return catalogFormat === "compatible" || (catalogFormat === "anthropic") !== (format === "anthropic");
}

// Optional one-click official URL hint for OpenAI-compatible catalog models.
// Only shown while baseUrl is empty so an explicit gateway or saved route is
// never overwritten or redirected silently.
export function suggestedBaseUrlFor(form: Pick<ProfileForm, "model" | "format" | "baseUrl">) {
  if (form.format !== "openai" || form.baseUrl.trim() !== "") return undefined;
  const preset = MODEL_CATALOG.find((p) => p.id === form.model.trim());
  return preset?.format === "compatible" ? preset.suggestedBaseUrl : undefined;
}

// Only explicit catalogue selections use the published size automatically.
// A local deployment or a gateway alias may have a much smaller window.
export function profileWindow(form: Pick<ProfileForm, "cw" | "contextMode" | "model" | "limits">) {
  const preset = MODEL_CATALOG.find((p) => p.id === form.model.trim());
  const reported = form.limits?.context_window;
  const suggestedK = reported == null ? preset?.contextK : Math.min(1000, Math.floor(reported / 1000));
  const automatic =
    !!suggestedK && (form.contextMode === "catalog" || (form.contextMode === "detect" && reported != null));
  const cw = automatic ? String(suggestedK) : form.cw;
  return {
    cw,
    contextK: Math.min(1000, Number(cw) || 200),
    suggestedK,
    automatic,
    reported: reported != null,
    maxOutput: form.limits?.max_output_tokens ?? (reported == null ? preset?.maxOutput : undefined),
  };
}

export function modelLimitsFor(limits: Record<string, LLMModelLimits> | undefined, model: string) {
  const id = model.trim();
  return limits && Object.hasOwn(limits, id) ? limits[id] : undefined;
}
