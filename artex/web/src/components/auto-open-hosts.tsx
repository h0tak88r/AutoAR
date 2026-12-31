import * as React from "react";

import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// AutoOpenHostsSwitch lets the new hosts of a hunt open without a click: in the New hunt form and on
// the page of a hunt.
export function AutoOpenHostsSwitch({
  id,
  checked,
  disabled,
  onChange,
}: {
  id: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (on: boolean) => void;
}) {
  return (
    <div className="grid gap-2">
      <div className="flex items-center gap-2">
        <Switch
          id={id}
          aria-describedby={`${id}-note`}
          checked={checked}
          disabled={disabled}
          onCheckedChange={onChange}
        />
        <Label htmlFor={id}>{t("Approve new hosts automatically")}</Label>
      </div>
      <p id={`${id}-note`} className="text-muted-foreground text-xs">
        {t(
          "A host the AutoAi run asks for opens at once, without you. What the program or a rule excludes, private addresses, and hosts you refused or closed again stay closed. The approval records show each one.",
        )}
      </p>
    </div>
  );
}

// TaskAutoOpenHosts is that switch for a hunt that exists. It shows what the server stored.
export function TaskAutoOpenHosts({ taskId, value, finished }: { taskId: string; value: boolean; finished: boolean }) {
  const [on, setOn] = React.useState(value);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  async function change(next: boolean) {
    setBusy(true);
    setError("");
    try {
      setOn((await api.setTaskAutoOpenHosts(taskId, next)).auto_open_hosts === true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-md border px-2.5 py-2 text-sm">
      <AutoOpenHostsSwitch
        id={`task-auto-open-hosts-${taskId}`}
        checked={on}
        disabled={busy || finished}
        onChange={(next) => void change(next)}
      />
      {error && <span className="text-red-500 text-xs">{error}</span>}
    </div>
  );
}
