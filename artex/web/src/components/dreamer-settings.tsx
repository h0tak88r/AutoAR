"use client";

import * as React from "react";

import Link from "next/link";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { intlLocale, t } from "@/i18n";
import { http } from "@/lib/api";
import { ApiError } from "@/lib/api-fetch";
import { updateQuery } from "@/lib/navigation";

interface DreamerSettingsValue {
  enabled: boolean;
  revision: string;
  passes_today: number;
  input_tokens: number;
  output_tokens: number;
  last_error?: string;
  last_run_at?: string;
}

type Change = Pick<DreamerSettingsValue, "enabled" | "revision">;

async function requestSettings(path: string, signal: AbortSignal, change?: Change) {
  const init = change ? { method: "PUT", body: JSON.stringify(change) } : {};
  const value = await http<DreamerSettingsValue>(path, { cache: "no-store", signal, ...init });
  if (typeof value.enabled !== "boolean" || typeof value.revision !== "string" || !/^[0-9]+$/.test(value.revision)) {
    throw new Error("invalid settings");
  }
  if (change && value.enabled !== change.enabled) throw new Error("unexpected saved setting");
  return value;
}

export function DreamerSettings({ taskId }: { taskId: string }) {
  const [stored, setStored] = React.useState<DreamerSettingsValue | null>(null);
  const [enabled, setEnabled] = React.useState(false);
  const [pending, setPending] = React.useState<"load" | "save" | null>("load");
  const [error, setError] = React.useState("");
  const active = React.useRef<AbortController | null>(null);
  const id = encodeURIComponent(taskId);
  const path = `/tasks/${id}/dreamer/settings`;
  const locked = !!pending || !stored;

  const sync = React.useCallback(
    async (change?: Change) => {
      active.current?.abort();
      active.current = new AbortController();
      const { signal } = active.current;
      setPending(change ? "save" : "load");
      setError("");
      if (!change) setStored(null);
      try {
        let conflict = false;
        const value = await requestSettings(path, signal, change).catch((err) => {
          if (!change || signal.aborted) throw err;
          // A lost response can hide a commit. Read once without repeating the write.
          conflict = err instanceof ApiError && err.status === 409;
          setStored(null);
          return requestSettings(path, signal);
        });
        if (signal.aborted) return;
        setStored(value);
        if (!change || conflict) setEnabled(value.enabled);
        if (conflict) {
          setError(t("Dreamer settings changed elsewhere. Review the current setting before saving again."));
        } else if (change && value.enabled !== change.enabled) {
          setError(t("Could not save Dreamer settings. Your change is still here."));
        }
      } catch {
        if (!signal.aborted) setError(t("Could not load Dreamer settings. Reload to retry."));
      } finally {
        if (!signal.aborted) setPending(null);
      }
    },
    [path],
  );

  React.useEffect(() => {
    void sync();
    return () => active.current?.abort();
  }, [sync]);

  const save = () => stored && sync({ enabled, revision: stored.revision });
  return (
    <Card data-testid="dreamer-settings">
      <CardHeader>
        <CardTitle>Dreamer</CardTitle>
        <CardDescription id="dreamer-effects" className="space-y-1">
          <p>
            {t(
              "When you enable Dreamer and save, it reviews AutoAi run records and adds unverified facts or open intents without further approval. For active runs, these can affect what the run does next.",
            )}
          </p>
          <p>
            {t("Turning Dreamer off and saving stops new additions. Existing candidates, facts and intents remain.")}
          </p>
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-center justify-between gap-4">
          <label htmlFor="dreamer-enabled" className="font-medium text-sm">
            {t("Enable Dreamer for this AutoAi run")}
          </label>
          <Switch
            id="dreamer-enabled"
            aria-describedby="dreamer-effects"
            checked={enabled}
            onCheckedChange={setEnabled}
            disabled={locked}
          />
        </div>
        <p className="text-sm text-muted-foreground">
          {t(
            "Off by default. Runs while the AutoAi run is active and for completed AutoAi runs with unprocessed records, with at least five minutes between attempts and up to 48 attempts per day.",
          )}
        </p>
        {stored && (
          <div className="space-y-1 text-xs text-muted-foreground" data-testid="dreamer-saved-status">
            <p>{stored.enabled ? t("Enabled") : t("Disabled")}</p>
            <p>{t("Attempts today: {count}", { count: stored.passes_today ?? 0 })}</p>
            <p>
              {t("Dreamer tokens: {input} input / {output} output", {
                input: (stored.input_tokens ?? 0).toLocaleString(intlLocale),
                output: (stored.output_tokens ?? 0).toLocaleString(intlLocale),
              })}
            </p>
            {stored.last_run_at && (
              <p>
                {t("Last completed pass: {time}", { time: new Date(stored.last_run_at).toLocaleString(intlLocale) })}
              </p>
            )}
            {stored.last_error && (
              <p>
                {stored.last_error === "model_unavailable"
                  ? t("Configure an available LLM profile to run Dreamer.")
                  : t("The last attempt did not complete. It will retry within the normal limits.")}
              </p>
            )}
          </div>
        )}
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button onClick={save} disabled={locked || enabled === stored.enabled}>
            {pending === "save" ? t("Saving…") : t("Save")}
          </Button>
          <Button variant="outline" onClick={() => sync()} disabled={!!pending}>
            {t("Reload")}
          </Button>
          <Link
            prefetch={false}
            className="text-sm underline"
            href={`/function/tasks/detail/?id=${id}&tab=broadcast`}
            onNavigate={(event) => {
              event.preventDefault(); // the page is this one: only its tab changes
              updateQuery({ tab: "broadcast" });
            }}
          >
            {t("View Dreamer candidates")}
          </Link>
        </div>
      </CardContent>
    </Card>
  );
}
