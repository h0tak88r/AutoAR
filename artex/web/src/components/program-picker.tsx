"use client";

import * as React from "react";

import { OwnProgramForm } from "@/components/own-program-form";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { HuntProgram, HuntProgramRef } from "@/lib/types";

const SEARCH_DELAY_MS = 250;

type Results = { programs: HuntProgram[]; error: string; loading: boolean };

// ProgramPicker chooses the AutoAR program a hunt or a template is for. The list sits
// inside the form rather than in a popover, so it also works on a phone.
export function ProgramPicker({
  program,
  onChange,
}: {
  program: HuntProgramRef | null;
  onChange: (program: HuntProgramRef | null) => void;
}) {
  const [searching, setSearching] = React.useState(false);
  const [adding, setAdding] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [results, setResults] = React.useState<Results>({ programs: [], error: "", loading: true });
  const inputID = React.useId();

  React.useEffect(() => {
    if (!searching) return;
    const request = new AbortController();
    setResults((current) => ({ ...current, loading: true }));
    const timer = setTimeout(
      () => {
        api
          .huntPrograms(query.trim(), request.signal)
          .then((programs) => {
            if (!request.signal.aborted) setResults({ programs, error: "", loading: false });
          })
          .catch((error) => {
            if (!request.signal.aborted) {
              setResults({ programs: [], error: (error as Error).message, loading: false });
            }
          });
      },
      query ? SEARCH_DELAY_MS : 0,
    );
    return () => {
      clearTimeout(timer);
      request.abort();
    };
  }, [searching, query]);

  const choose = (next: HuntProgramRef | null) => {
    onChange(next);
    setAdding(false);
    setSearching(false);
    setQuery("");
  };

  if (adding) {
    return (
      <div className="grid gap-2">
        <Label>{t("Program")}</Label>
        <OwnProgramForm name={query.trim()} onAdded={choose} onCancel={() => setAdding(false)} />
      </div>
    );
  }

  if (program && !searching) {
    return (
      <div className="grid gap-2">
        <Label>{t("Program")}</Label>
        <div className="flex min-w-0 flex-wrap items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2">
          <div className="min-w-0 flex-1">
            <p className="truncate font-medium text-sm">{program.name || program.handle}</p>
            <p className="truncate text-muted-foreground text-xs">
              {program.platform} · {program.handle}
            </p>
          </div>
          <Button type="button" size="sm" variant="outline" onClick={() => setSearching(true)}>
            {t("Change")}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={() => choose(null)}>
            {t("No program")}
          </Button>
        </div>
      </div>
    );
  }

  if (!searching) {
    return (
      <div className="grid gap-2">
        <Label>{t("Program")}</Label>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setSearching(true)}>
            {t("Choose a program")}
          </Button>
          <Button type="button" variant="ghost" size="sm" onClick={() => setAdding(true)}>
            {t("Add a program")}
          </Button>
          <span className="min-w-48 flex-1 text-muted-foreground text-xs">
            {t("Its scope and rules are filled in for you. Add one that is not in the list, such as a private one.")}
          </span>
        </div>
      </div>
    );
  }

  return (
    <div className="grid gap-2">
      <Label htmlFor={inputID}>{t("Program")}</Label>
      <div className="flex gap-2">
        <Input
          id={inputID}
          autoFocus
          value={query}
          placeholder={t("Search programs by name or handle")}
          onChange={(event) => setQuery(event.target.value)}
        />
        <Button type="button" variant="ghost" onClick={() => setSearching(false)}>
          {t("Cancel")}
        </Button>
      </div>
      <div className="max-h-56 overflow-y-auto rounded-lg border" aria-busy={results.loading}>
        {results.programs.map((item) => (
          <button
            key={`${item.platform}/${item.handle}`}
            type="button"
            disabled={item.paused}
            onClick={() => choose({ platform: item.platform, handle: item.handle, name: item.name })}
            className="flex w-full items-center gap-3 border-b px-3 py-2 text-start last:border-0 hover:bg-accent disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:bg-transparent"
          >
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm">{item.name || item.handle}</span>
              <span className="block truncate text-muted-foreground text-xs">
                {item.platform} · {item.handle}
              </span>
            </span>
            {item.paused ? (
              <Badge variant="outline">{t("Paused")}</Badge>
            ) : (
              <span className="shrink-0 text-muted-foreground text-xs tabular-nums">
                {t("{count} in scope", { count: item.in_scope })}
              </span>
            )}
          </button>
        ))}
        {results.programs.length === 0 && (
          <div
            className="flex items-center gap-2 px-3 py-3 text-muted-foreground text-sm"
            role={results.error ? "alert" : undefined}
          >
            {results.loading && <Spinner />}
            {results.loading && t("Loading…")}
            {!results.loading &&
              (results.error
                ? t("Could not load the programs: {error}", { error: results.error })
                : t("No matching program"))}
            {!results.loading && !results.error && (
              <Button type="button" variant="link" size="sm" className="h-auto p-0" onClick={() => setAdding(true)}>
                {t("Add a program")}
              </Button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
