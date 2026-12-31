import * as React from "react";

import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// BugHuntChoice is the mode of a hunt, Bug hunt or Pentest: in the New hunt form and on the page of
// a hunt.
export function BugHuntChoice({
  id,
  value,
  disabled,
  onChange,
}: {
  id: string;
  value: boolean;
  disabled?: boolean;
  onChange: (bugHunt: boolean) => void;
}) {
  const modes = [
    {
      key: "bug",
      name: t("Bug hunt"),
      about: t(
        "For bounty programs. Leaves out what can only end in a low and records no lows. A low that leads to something worse is still followed.",
      ),
    },
    {
      key: "pentest",
      name: t("Pentest"),
      about: t("Tests and records every weakness, lows too. Takes longer."),
    },
  ];
  return (
    <RadioGroup
      aria-label={t("Mode")}
      className="gap-3 sm:grid-cols-2"
      disabled={disabled}
      value={value ? "bug" : "pentest"}
      onValueChange={(next) => onChange(next === "bug")}
    >
      {modes.map(({ key, name, about }) => (
        <div key={key} className="flex items-start gap-2 rounded-lg border p-3">
          <RadioGroupItem id={`${id}-${key}`} value={key} aria-describedby={`${id}-${key}-note`} className="mt-0.5" />
          <div className="grid gap-1">
            <Label htmlFor={`${id}-${key}`}>{name}</Label>
            <p id={`${id}-${key}-note`} className="text-muted-foreground text-xs">
              {about}
            </p>
          </div>
        </div>
      ))}
    </RadioGroup>
  );
}

// TaskBugHunt is that choice for a hunt that exists. It shows what the server stored.
export function TaskBugHunt({ taskId, value, finished }: { taskId: string; value: boolean; finished: boolean }) {
  const [on, setOn] = React.useState(value);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  async function change(next: boolean) {
    setBusy(true);
    setError("");
    try {
      setOn((await api.setTaskBugHunt(taskId, next)).bug_hunt === true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-2 text-sm">
      <span className="font-medium">{t("Mode")}</span>
      <BugHuntChoice
        id={`task-mode-${taskId}`}
        value={on}
        disabled={busy || finished}
        onChange={(next) => void change(next)}
      />
      {!finished && (
        <span className="text-muted-foreground text-xs">
          {t("A change counts from the next check on. What was recorded stays.")}
        </span>
      )}
      {error && <span className="text-red-500 text-xs">{error}</span>}
    </div>
  );
}
