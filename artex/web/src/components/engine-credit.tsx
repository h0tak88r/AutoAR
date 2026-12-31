import { APP_CONFIG } from "@/config/app-config";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

const LINK = "underline underline-offset-2 hover:text-foreground";

// EngineCredit names the engine and its license, and links to the source of what
// runs here. The AGPL-3.0 requires both to stay visible.
export function EngineCredit({ className }: { className?: string }) {
  return (
    <p className={cn("text-muted-foreground text-xs leading-relaxed", className)}>
      <a href={APP_CONFIG.engineUrl} target="_blank" rel="noreferrer" className={LINK}>
        {t("AutoAi engine based on ARTEX (AGPL-3.0)")}
      </a>
      {" · "}
      <a href={APP_CONFIG.sourceUrl} target="_blank" rel="noreferrer" className={LINK}>
        {t("Source")}
      </a>
    </p>
  );
}
