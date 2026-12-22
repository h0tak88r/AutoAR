"use client";

import { Languages } from "lucide-react";

import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { LOCALES, type Locale, locale, setLocale, t } from "@/i18n";

// LanguageSelect changes the language of these pages. compact is the icon in the
// thin row of AutoAR's frame.
export function LanguageSelect({ id, compact = false }: { id?: string; compact?: boolean }) {
  return (
    <Select value={locale} onValueChange={(v: string) => v && setLocale(v as Locale)}>
      {compact ? (
        <SelectTrigger
          size="sm"
          className="border-0 px-1.5 text-muted-foreground hover:bg-muted dark:bg-transparent"
          aria-label={t("Language")}
          title={t("Language")}
        >
          <Languages />
        </SelectTrigger>
      ) : (
        <SelectTrigger id={id} size="sm" className="w-full text-xs">
          <SelectValue placeholder={t("Language")} />
        </SelectTrigger>
      )}
      <SelectContent position={compact ? "popper" : undefined} align="end">
        <SelectGroup>
          {LOCALES.map((l) => (
            <SelectItem key={l.code} className="text-xs" value={l.code}>
              {l.label}
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );
}
