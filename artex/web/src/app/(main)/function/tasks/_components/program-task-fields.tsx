"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";

import {
  MAX_TIMEOUT_MIN,
  MAX_WORKERS,
  type ProgramTaskAction,
  type ProgramTaskState,
  programTaskLimits,
} from "../_state/program-task.reducer";

// Rows shown at once; the filter reaches the rest of a very large scope.
const MAX_ROWS = 200;

// ProgramTaskFields is the New task form once a program is chosen: which in-scope
// assets to test, what to look for and, for an admin, the test accounts to use.
export function ProgramTaskFields({
  state,
  dispatch,
  admin,
}: {
  state: ProgramTaskState;
  dispatch: React.Dispatch<ProgramTaskAction>;
  admin: boolean;
}) {
  const { program, detail } = state;
  const [attempt, setAttempt] = React.useState(0);

  // Loaded once per program: reopening the form must not tick again what was unticked.
  // attempt only asks for the scope again, hence the void.
  const loaded = detail !== null;
  React.useEffect(() => {
    void attempt;
    if (!program || loaded) return;
    const request = new AbortController();
    const live = () => !request.signal.aborted;
    api
      .huntProgram(program.platform, program.handle, request.signal)
      .then((next) => live() && dispatch({ type: "detailLoaded", detail: next }))
      .catch((error) => live() && dispatch({ type: "detailFailed", error: (error as Error).message }));
    return () => request.abort();
  }, [program, loaded, attempt, dispatch]);

  React.useEffect(() => {
    if (!program || !admin) return;
    const request = new AbortController();
    const live = () => !request.signal.aborted;
    api
      .huntTestAccounts(program.handle, request.signal)
      .then((accounts) => live() && dispatch({ type: "accountsLoaded", accounts }))
      .catch((error) => live() && dispatch({ type: "accountsFailed", error: (error as Error).message }));
    return () => request.abort();
  }, [program, admin, dispatch]);

  return (
    <div className="grid gap-5">
      {detail ? (
        <ScopePicker state={state} dispatch={dispatch} />
      ) : state.detailError ? (
        <div className="flex items-center justify-between gap-3 text-destructive text-sm" role="alert">
          <span>{t("Could not load the scope: {error}", { error: state.detailError })}</span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => {
              dispatch({ type: "detailFailed", error: "" });
              setAttempt((n) => n + 1);
            }}
          >
            {t("Retry")}
          </Button>
        </div>
      ) : (
        <div className="flex items-center gap-2 text-muted-foreground text-sm">
          <Spinner /> {t("Loading…")}
        </div>
      )}

      <div className="grid gap-2">
        <Label htmlFor="program-task-goal">{t("Goal")}</Label>
        <Textarea
          id="program-task-goal"
          className="min-h-24"
          placeholder={t("What to look for, e.g. access to another user's records")}
          value={state.goal}
          onChange={(e) => dispatch({ type: "fieldChanged", field: "goal", value: e.target.value })}
        />
      </div>
      <div className="grid gap-2">
        <Label htmlFor="program-task-name">{t("Name (optional)")}</Label>
        <Input
          id="program-task-name"
          value={state.name}
          onChange={(e) => dispatch({ type: "fieldChanged", field: "name", value: e.target.value })}
        />
      </div>
      <div className="grid gap-2">
        <Label htmlFor="program-task-instructions">{t("Instructions (optional)")}</Label>
        <Textarea
          id="program-task-instructions"
          className="min-h-20"
          placeholder={t("Anything the agents should know or avoid")}
          value={state.instructions}
          onChange={(e) => dispatch({ type: "fieldChanged", field: "instructions", value: e.target.value })}
        />
      </div>
      <div className="grid gap-2">
        <Label htmlFor="program-task-limits">{t("Limits")}</Label>
        <Textarea
          id="program-task-limits"
          className="min-h-28"
          aria-describedby="program-task-limits-hint"
          value={programTaskLimits(state)}
          onChange={(e) => dispatch({ type: "fieldChanged", field: "limits", value: e.target.value })}
        />
        <p id="program-task-limits-hint" className="text-muted-foreground text-xs">
          {t("What the agents must not do, one per line.")}
        </p>
      </div>

      {admin && <AccountPicker state={state} dispatch={dispatch} />}

      <div className="grid gap-4 sm:grid-cols-2">
        <div className="grid content-start gap-2">
          <Label htmlFor="program-task-workers">{t("Workers (optional)")}</Label>
          <Input
            id="program-task-workers"
            type="number"
            min={1}
            max={MAX_WORKERS}
            placeholder={t("Empty = default")}
            value={state.workers}
            onChange={(e) => dispatch({ type: "fieldChanged", field: "workers", value: e.target.value })}
          />
        </div>
        <div className="grid content-start gap-2">
          <Label htmlFor="program-task-timeout">{t("Hunt timeout (minutes, optional)")}</Label>
          <Input
            id="program-task-timeout"
            type="number"
            min={0}
            max={MAX_TIMEOUT_MIN}
            placeholder={t("Empty = no limit")}
            value={state.timeoutMin}
            onChange={(e) => dispatch({ type: "fieldChanged", field: "timeoutMin", value: e.target.value })}
          />
        </div>
      </div>

      {/* biome-ignore lint/a11y/noLabelWithoutControl: Checkbox renders the control inside this label. */}
      <label className="flex cursor-pointer items-start gap-2 text-sm">
        <Checkbox
          className="mt-0.5"
          checked={state.blind}
          onCheckedChange={(checked) => dispatch({ type: "blindTicked", ticked: checked === true })}
        />
        <span>
          {t("Blind hunt")}
          <span className="block text-muted-foreground text-xs">
            {t("The agents are not told what AutoAR already found or tested on this program.")}
          </span>
        </span>
      </label>
    </div>
  );
}

function ScopePicker({ state, dispatch }: { state: ProgramTaskState; dispatch: React.Dispatch<ProgramTaskAction> }) {
  const [filter, setFilter] = React.useState("");
  const inScope = state.detail?.in_scope ?? [];
  const outOfScope = state.detail?.out_of_scope ?? [];
  const notes = state.detail?.policy_notes ?? [];
  const needle = filter.trim().toLowerCase();
  const matching = needle ? inScope.filter((asset) => asset.toLowerCase().includes(needle)) : inScope;
  const allTicked = matching.length > 0 && matching.every((asset) => state.targets.has(asset));
  const tickedCount = inScope.filter((asset) => state.targets.has(asset)).length;

  if (inScope.length === 0) {
    return (
      <p className="text-muted-foreground text-sm" role="alert">
        {t("This program has no in-scope assets in AutoAR, so there is nothing to test. Sync its scope first.")}
      </p>
    );
  }

  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-sm">{t("Assets to test")}</span>
        <span className="text-muted-foreground text-xs tabular-nums">
          {t("{count} of {total} ticked", { count: tickedCount, total: inScope.length })}
        </span>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          className="ml-auto h-7 text-xs"
          disabled={matching.length === 0}
          onClick={() => dispatch({ type: "targetsTicked", targets: matching, ticked: !allTicked })}
        >
          {allTicked ? t("Untick all") : t("Tick all")}
        </Button>
      </div>
      {inScope.length > 8 && (
        <Input
          value={filter}
          aria-label={t("Filter assets")}
          placeholder={t("Filter assets")}
          onChange={(e) => setFilter(e.target.value)}
        />
      )}
      <ul className="max-h-56 overflow-y-auto rounded-lg border py-1">
        {matching.slice(0, MAX_ROWS).map((asset) => (
          <li key={asset}>
            {/* biome-ignore lint/a11y/noLabelWithoutControl: Checkbox renders the control inside this label. */}
            <label className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-sm hover:bg-accent">
              <Checkbox
                checked={state.targets.has(asset)}
                onCheckedChange={(checked) =>
                  dispatch({ type: "targetsTicked", targets: [asset], ticked: checked === true })
                }
              />
              <span className="min-w-0 break-all font-mono text-xs">{asset}</span>
            </label>
          </li>
        ))}
        {matching.length > MAX_ROWS && (
          <li className="px-3 py-1.5 text-muted-foreground text-xs">
            {t("{count} more; use the filter to find them", { count: matching.length - MAX_ROWS })}
          </li>
        )}
      </ul>
      {(outOfScope.length > 0 || notes.length > 0) && (
        <details className="text-xs">
          <summary className="cursor-pointer text-muted-foreground">
            {t("Rules the agents get: {count} out-of-scope assets, {notes} policy notes", {
              count: outOfScope.length,
              notes: notes.length,
            })}
          </summary>
          <div className="mt-2 grid max-h-48 gap-1 overflow-y-auto rounded-lg border bg-muted/40 p-3">
            {outOfScope.slice(0, MAX_ROWS).map((asset) => (
              <span key={asset} className="break-all font-mono text-muted-foreground line-through">
                {asset}
              </span>
            ))}
            {notes.map((note) => (
              <span key={note} className="whitespace-pre-wrap">
                {note}
              </span>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

function AccountPicker({ state, dispatch }: { state: ProgramTaskState; dispatch: React.Dispatch<ProgramTaskAction> }) {
  return (
    <div className="grid gap-2">
      <span className="font-medium text-sm">{t("Test accounts (optional)")}</span>
      {state.accountsError ? (
        <p className="text-destructive text-xs" role="alert">
          {t("Could not load the test accounts: {error}", { error: state.accountsError })}
        </p>
      ) : state.accounts === null ? (
        <p className="text-muted-foreground text-xs">{t("Loading…")}</p>
      ) : state.accounts.length === 0 ? (
        <p className="text-muted-foreground text-xs">{t("No test accounts saved for this program.")}</p>
      ) : (
        <ul className="max-h-48 overflow-y-auto rounded-lg border py-1">
          {state.accounts.map((account) => (
            <li key={account.id}>
              {/* biome-ignore lint/a11y/noLabelWithoutControl: Checkbox renders the control inside this label. */}
              <label className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-sm hover:bg-accent">
                <Checkbox
                  checked={state.accountIDs.has(account.id)}
                  onCheckedChange={(checked) =>
                    dispatch({ type: "accountTicked", id: account.id, ticked: checked === true })
                  }
                />
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{account.login}</span>
                  <span className="block truncate text-muted-foreground text-xs">
                    {[account.host, account.role, account.note].filter(Boolean).join(" · ")}
                  </span>
                </span>
              </label>
            </li>
          ))}
        </ul>
      )}
      <p className="text-muted-foreground text-xs">
        {t("The agents sign in with the accounts you tick, so their passwords are sent to the AI models.")}
      </p>
    </div>
  );
}
