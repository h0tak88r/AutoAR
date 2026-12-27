import { PaperclipIcon, XIcon } from "lucide-react";

import { t } from "@/i18n";
import { formatBytes } from "@/lib/format";
import type { ChatAttachment } from "@/lib/types";

// The files that were uploaded for a message and go with it when it is sent.
export function AttachmentChips({
  attachments,
  onRemove,
}: {
  attachments: ChatAttachment[];
  onRemove: (path: string) => void;
}) {
  if (attachments.length === 0) return null;
  return (
    <div className="flex flex-wrap gap-1.5">
      {attachments.map((a) => (
        <div
          key={a.path}
          className="flex items-center gap-1.5 rounded-md border bg-muted/50 px-2 py-1 text-xs"
          title={a.path}
        >
          <PaperclipIcon className="size-3 shrink-0 text-primary" />
          <span className="max-w-[160px] truncate">{a.name}</span>
          <span className="text-muted-foreground">{formatBytes(a.size)}</span>
          <button
            type="button"
            className="ms-0.5 text-muted-foreground hover:text-foreground"
            onClick={() => onRemove(a.path)}
            title={t("Remove")}
          >
            <XIcon className="size-3" />
          </button>
        </div>
      ))}
    </div>
  );
}
