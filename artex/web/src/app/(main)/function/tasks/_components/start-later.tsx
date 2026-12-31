"use client";

import * as React from "react";

import { toast } from "sonner";

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { HuntRepeat, HuntSchedule, HuntWhen } from "@/lib/types";

import { laterFrom } from "../_state/start-later";

// StartLater is the time of a hunt that AutoAR starts by itself; null = it starts now.
export function StartLater({ value, onChange }: { value: HuntWhen | null; onChange: (next: HuntWhen | null) => void }) {
  const repeats: [HuntRepeat, string][] = [
    ["once", t("Does not repeat")],
    ["daily", t("Every day")],
    ["weekly", t("Every week")],
    ["monthly", t("Every month")],
  ];
  return (
    <div className="grid gap-3 border-t p-4">
      {!value?.id && (
        <div className="flex items-center gap-2">
          <Switch
            id="hunt-later"
            checked={value !== null}
            onCheckedChange={(on) => onChange(on ? laterFrom(new Date()) : null)}
          />
          <Label htmlFor="hunt-later">{t("Start later")}</Label>
        </div>
      )}
      {value && (
        <>
          <div className="flex flex-wrap gap-3">
            <div className="grid gap-2">
              <Label htmlFor="hunt-later-at">{t("First run")}</Label>
              <Input
                id="hunt-later-at"
                className="w-fit"
                type="datetime-local"
                aria-describedby="hunt-later-note"
                value={value.at}
                onChange={(e) => onChange({ ...value, at: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="hunt-later-repeat">{t("Repeat")}</Label>
              <NativeSelect
                id="hunt-later-repeat"
                value={value.repeat}
                onChange={(e) => onChange({ ...value, repeat: e.target.value as HuntRepeat })}
              >
                {repeats.map(([repeat, label]) => (
                  <NativeSelectOption key={repeat} value={repeat}>
                    {label}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
          </div>
          <p id="hunt-later-note" className="text-muted-foreground text-xs">
            {t(
              "{zone} time. The program's scope is read again before each run. A run is left out while the last AutoAi run is running or paused.",
              { zone: value.timezone },
            )}
          </p>
        </>
      )}
    </div>
  );
}

// useScheduleToEdit hands over the schedule that AutoAR's Scans page opens this page with.
export function useScheduleToEdit(onLoaded: (schedule: HuntSchedule) => void) {
  const loaded = React.useRef(onLoaded);
  React.useEffect(() => {
    const url = new URL(window.location.href);
    const id = Number(url.searchParams.get("schedule"));
    if (!id) return;
    url.searchParams.delete("schedule");
    window.history.replaceState(window.history.state, "", url);
    api
      .huntSchedule(id)
      .then((schedule) => loaded.current(schedule))
      .catch((e) => toast.error(t("Could not load the schedule: {error}", { error: (e as Error).message })));
  }, []);
}
