type ApprovalPresentationRow = {
  tool_name?: string;
  reason?: string;
};

type ApprovalCommandRow = {
  tool_name?: string;
  tool_input?: Record<string, unknown> | null;
  effective_command?: string;
};

const titlePrefix = "Title: ";

// approvalTitle promotes the backend's persisted action-specific title. Older
// rows and non-target asks retain a useful tool-specific fallback.
export function approvalTitle(row: ApprovalPresentationRow | null | undefined, fallbackTool = ""): string {
  const first = row?.reason?.split("\n", 1)[0]?.trim();
  if (first?.startsWith(titlePrefix) && first.length > titlePrefix.length) return first.slice(titlePrefix.length);
  const tool = (row?.tool_name ? row.tool_name : undefined) ?? fallbackTool;
  switch (tool) {
    case "Bash":
    case "bash":
    case "shell_open":
    case "shell_send":
    case "Monitor":
      return "Review shell command";
    case "py_exec":
      return "Review Python code";
    case "WebFetch":
      return "Review HTTP request";
    default:
      return tool ? `Review ${tool} request` : "Review agent request";
  }
}

// approvalReason removes a promoted title from the detail body while leaving
// legacy and rule-authored reasons byte-for-byte unchanged.
export function approvalReason(reason: string | undefined): string {
  if (!reason?.startsWith(titlePrefix)) return reason ?? "";
  const newline = reason.indexOf("\n");
  return newline < 0 ? "" : reason.slice(newline + 1);
}

// approvalCommand prefers the backend's canonical effective_command (derived
// with Go struct decoding so case-colliding JSON keys, shell_send decoding, and
// ExecuteExtraTool unwrapping match execution) and falls back to raw tool_input
// extraction when absent.
export function approvalCommand(
  row: ApprovalCommandRow | null | undefined,
  detail?: ApprovalCommandRow | null | undefined,
): string | undefined {
  if (typeof row?.effective_command === "string" && row.effective_command.length > 0) {
    return row.effective_command;
  }
  if (typeof detail?.effective_command === "string" && detail.effective_command.length > 0) {
    return detail.effective_command;
  }
  const source = row ?? detail;
  if (!source) return undefined;
  const raw = source.tool_name === "py_exec" ? source.tool_input?.code : source.tool_input?.command;
  return typeof raw === "string" && raw.length > 0 ? raw : undefined;
}

// approvalArgumentsPreview prefers effective_command when non-empty so the
// overview table shows the canonical command before a row is expanded.
export function approvalArgumentsPreview(row: ApprovalCommandRow | null | undefined): string {
  if (typeof row?.effective_command === "string" && row.effective_command.length > 0) {
    return row.effective_command;
  }
  return JSON.stringify(row?.tool_input ?? {});
}
