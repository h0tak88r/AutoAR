import * as React from "react";

import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// NoAccountsSwitch is the switch of a hunt whose program allows no accounts: in the New hunt form
// and on the page of a hunt.
export function NoAccountsSwitch({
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
        <Label htmlFor={id}>{t("No accounts")}</Label>
      </div>
      <p id={`${id}-note`} className="text-muted-foreground text-xs">
        {t("The program allows no accounts: the run signs in nowhere and never asks for one.")}
      </p>
    </div>
  );
}

// TaskNoAccounts is that switch for a hunt that exists. It shows what the server stored.
export function TaskNoAccounts({ taskId, value, finished }: { taskId: string; value: boolean; finished: boolean }) {
  const [on, setOn] = React.useState(value);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  async function change(next: boolean) {
    setBusy(true);
    setError("");
    try {
      setOn((await api.setTaskNoAccounts(taskId, next)).no_accounts === true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-md border px-2.5 py-2 text-sm">
      <NoAccountsSwitch
        id={`task-no-accounts-${taskId}`}
        checked={on}
        disabled={busy || finished}
        onChange={(next) => void change(next)}
      />
      {error && <span className="text-red-500 text-xs">{error}</span>}
    </div>
  );
}
