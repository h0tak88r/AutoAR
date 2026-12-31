"use client";

import { Button } from "@/components/ui/button";

export function ChangedElsewhereNotice({
  message,
  action,
  onAction,
  disabled,
}: {
  message: string;
  action: string;
  onAction: () => void;
  disabled: boolean;
}) {
  return (
    <div role="alert" className="flex items-center justify-between gap-3 text-amber-600 text-sm dark:text-amber-500">
      <span className="break-all">{message}</span>
      <Button variant="outline" size="sm" onClick={onAction} disabled={disabled}>
        {action}
      </Button>
    </div>
  );
}
