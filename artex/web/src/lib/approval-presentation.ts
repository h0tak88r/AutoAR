type ApprovalPresentationRow = {
  tool_name?: string;
  reason?: string;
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
