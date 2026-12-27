"use client";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";

export function ReadErrorNotice({ error, onRetry }: { error: Error | null; onRetry: () => void }) {
  return (
    <div className="flex items-center justify-between gap-3 text-destructive text-sm">
      <span role="alert" className="wrap-anywhere">
        {t("Load failed: {error}", { error: error?.message ?? "" })}
      </span>
      <Button variant="outline" size="sm" onClick={onRetry}>
        {t("Retry")}
      </Button>
    </div>
  );
}
