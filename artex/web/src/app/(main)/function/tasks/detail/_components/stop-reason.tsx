import { InfoIcon } from "lucide-react";

import { t } from "@/i18n";
import type { Task } from "@/lib/types";

// StopReason says why a task failed, or why the engine paused or ended it by itself.
export function StopReason({ task }: { task: Pick<Task, "status" | "paused" | "pause_reason" | "end_reason"> }) {
  const reason = task.paused ? task.pause_reason : task.end_reason;
  if (!reason) return null;
  return (
    <div
      role="status"
      className="flex max-h-32 shrink-0 items-start gap-2 overflow-y-auto border-b bg-muted/50 px-4 py-1.5 text-xs"
    >
      <InfoIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
      <p className="min-w-0 flex-1 break-words">
        {task.status === "failed" && <span className="font-semibold">{t("Why it failed:")}</span>} {reason}
      </p>
    </div>
  );
}
