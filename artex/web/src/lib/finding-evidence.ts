export type EvidenceValue = string | number | boolean | null | EvidenceValue[] | { [key: string]: EvidenceValue };

export type ParsedEvidence = {
  author?: string;
  content?: EvidenceValue;
  fields: [string, EvidenceValue][];
};

// Keep the original payload at the call site for raw display and copying.
export function parseFindingEvidence(raw?: string | null): ParsedEvidence | null {
  if (!raw?.trim()) return null;

  let value: EvidenceValue;
  try {
    value = JSON.parse(raw);
  } catch {
    return { content: raw, fields: [] };
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { content: value, fields: [] };
  }

  const parsed: ParsedEvidence = { fields: [] };
  // Prefer the PoC when both fields exist, regardless of their order in JSON.
  const primary = typeof value.poc === "string" && value.poc.trim() ? "poc" : "evidence";
  for (const [key, field] of Object.entries(value)) {
    if (key === "by" && typeof field === "string" && field.trim() && field.length <= 64) {
      parsed.author = field;
    } else if (key === primary && typeof field === "string") {
      parsed.content = field;
    } else {
      parsed.fields.push([key, field]);
    }
  }
  return parsed;
}
