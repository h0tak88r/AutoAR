"use client";

import * as React from "react";

import { type LucideIcon, MailIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import type { HuntInbox, HuntTestAccount } from "@/lib/types";

import { type ProgramTaskAction, type ProgramTaskState, programTaskLimits } from "../_state/program-task.reducer";

// Rows shown at once; the filter reaches the rest of a very large scope.
const MAX_ROWS = 200;

type Props = { state: ProgramTaskState; dispatch: React.Dispatch<ProgramTaskAction> };

// ProgramScope is what the chosen program brings: its assets to test and its rules.
export function ProgramScope({ state, dispatch }: Props) {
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

  return (
    <>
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

      {/* biome-ignore lint/a11y/noLabelWithoutControl: Checkbox renders the control inside this label. */}
      <label className="flex cursor-pointer items-start gap-2 text-sm">
        <Checkbox
          className="mt-0.5"
          checked={state.blind}
          onCheckedChange={(checked) => dispatch({ type: "blindTicked", ticked: checked === true })}
        />
        <span>
          {t("Blind AutoAi run")}
          <span className="block text-muted-foreground text-xs">
            {t("The agents are not told which findings and tests AutoAR already has on this program.")}
          </span>
        </span>
      </label>
    </>
  );
}

// ProgramRules is what the agents are told besides the program's own rules.
export function ProgramRules({ state, dispatch }: Props) {
  return (
    <>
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
    </>
  );
}

function ScopePicker({ state, dispatch }: Props) {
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
          className="ms-auto h-7 text-xs"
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
      {tickedCount > 0 && tickedCount < inScope.length && (
        <div className="grid gap-1">
          <div className="flex items-center gap-2">
            <Switch
              id="program-task-targets-only"
              aria-describedby="program-task-targets-only-note"
              checked={state.targetsOnly}
              onCheckedChange={(on) => dispatch({ type: "targetsOnlyTicked", ticked: on })}
            />
            <Label htmlFor="program-task-targets-only">{t("Only the ticked assets")}</Label>
          </div>
          <p id="program-task-targets-only-note" className="text-muted-foreground text-xs">
            {state.targetsOnly
              ? t(
                  "Covers them and nothing else. Another host is used only where one of them needs it, such as a sign-in or an API.",
                )
              : t("Names them as the targets, and covers the rest of the scope too.")}
          </p>
        </div>
      )}
      <ScopeRead platform={state.detail?.scope_from} at={state.detail?.scope_read_at} />
      {(outOfScope.length > 0 || notes.length > 0) && (
        <details className="min-w-0 text-xs">
          <summary className="cursor-pointer text-muted-foreground">
            {t("Rules the agents get (out-of-scope assets: {count}, policy notes: {notes})", {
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
              <span key={note} className="wrap-anywhere whitespace-pre-wrap">
                {note}
              </span>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

// ScopeRead says when AutoAR read the scope, as a warning after two days.
function ScopeRead({ platform, at }: { platform?: string; at?: number }) {
  if (!platform || !at) return null; // added by hand
  const read = new Date(at * 1000);
  const old = Date.now() - read.getTime() > 2 * 24 * 60 * 60 * 1000;
  return (
    <p className={old ? "text-amber-600 text-xs dark:text-amber-400" : "text-muted-foreground text-xs"}>
      {read.toDateString() === new Date().toDateString()
        ? t("Scope read from {platform} today, {time}", {
            platform,
            time: read.toLocaleTimeString(intlLocale, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }),
          })
        : t("Scope read from {platform} on {date}", {
            platform,
            date: read.toLocaleDateString(intlLocale, { dateStyle: "long" }),
          })}
    </p>
  );
}

// signupsOff says what keeps hunts from signing up, and where it is switched on.
function signupsOff(missing: string[] = []): string {
  const why = [];
  if (missing.includes("server"))
    why.push(
      t("Sign-ups are off on AutoAR's server: it needs {setting}.", { setting: "AUTOAR_HUNT_ALLOW_SENSITIVE=1" }),
    );
  if (missing.includes("mailbox"))
    why.push(t("No Gmail can be used. It is connected in AutoAR's Settings, under Integrations."));
  return why.join(" ");
}

// ProgramInbox is the Gmail connected in AutoAR's settings, and whether the hunt may sign up
// with it.
export function ProgramInbox({ state, dispatch }: Props) {
  const { program, inbox } = state;
  React.useEffect(() => {
    if (!program) return;
    const request = new AbortController();
    const loaded = (next: HuntInbox | null) => {
      if (!request.signal.aborted) dispatch({ type: "inboxLoaded", inbox: next });
    };
    api.huntInbox(program.platform, program.handle, request.signal).then(loaded, () => loaded(null));
    return () => request.abort();
  }, [program, dispatch]);

  const name = t("Email inbox");
  const ready = inbox && !inbox.missing?.length;
  const address = state.signupAddress || inbox?.address;
  const addresses = inbox?.addresses ?? [];
  return (
    <SignInRow
      icon={MailIcon}
      name={name}
      about={
        ready ? (
          <>
            {!state.signups && <span className="block">{t("Off: the AutoAi run makes no test accounts itself.")}</span>}
            <span className="text-foreground [overflow-wrap:anywhere]">{inbox.mailboxes.join(", ")}</span>
            <br />
            {address
              ? t("The AutoAi run may make up to 5 test accounts with {address}, and reads the mails to them.", {
                  address,
                })
              : t("The AutoAi run may make up to 5 test accounts with it, and reads the mails to them.")}
            {inbox.all_mail && ` ${t("It also reads all other mail in these mailboxes.")}`}
          </>
        ) : inbox ? (
          signupsOff(inbox.missing)
        ) : inbox === null ? (
          t("Could not check whether the AutoAi run can sign up.")
        ) : program ? (
          t("Loading…")
        ) : (
          t("Choose a program first.")
        )
      }
      action={
        <Switch
          aria-label={name}
          disabled={!ready}
          checked={state.signups}
          onCheckedChange={(on) => dispatch({ type: "signupsTicked", ticked: on })}
        />
      }
    >
      {state.signups && addresses.length > 1 && (
        <NativeSelect
          aria-label={t("Sign up with")}
          value={address}
          onChange={(e) => dispatch({ type: "signupAddressChosen", address: e.target.value })}
        >
          {addresses.map((a) => (
            <NativeSelectOption key={a} value={a}>
              {a}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      )}
    </SignInRow>
  );
}

// SignInRow is one way for a hunt to be signed in to its target.
export function SignInRow({
  icon: Icon,
  name,
  about,
  action,
  children,
}: {
  icon: LucideIcon;
  name: string;
  about: React.ReactNode;
  action?: React.ReactNode;
  children?: React.ReactNode;
}) {
  return (
    <div className="grid gap-3 p-3">
      <div className="flex items-start gap-3">
        <Icon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
        <div className="min-w-0 flex-1">
          <div className="font-medium text-sm">{name}</div>
          <div className="text-muted-foreground text-xs">{about}</div>
        </div>
        {action}
      </div>
      {children}
    </div>
  );
}

// AccountName is a saved test account in a list to choose from.
export function AccountName({ account }: { account: HuntTestAccount }) {
  return (
    <span className="min-w-0 flex-1">
      <span className="block truncate">{account.login}</span>
      <span className="block truncate text-muted-foreground text-xs">
        {account.sign_in === "ok" && <span className="text-foreground">{t("Sign-in saved")} · </span>}
        {account.sign_in === "expired" && (
          <span className="text-amber-700 dark:text-amber-300">{t("Saved sign-in expired")} · </span>
        )}
        {[account.host, account.role, account.note].filter(Boolean).join(" · ")}
      </span>
    </span>
  );
}

// ProgramAccounts are the test accounts AutoAR has for the program.
export function ProgramAccounts({ state, dispatch }: Props) {
  const { program, accounts, accountsError } = state;
  React.useEffect(() => {
    if (!program) return;
    const request = new AbortController();
    const live = () => !request.signal.aborted;
    api
      .huntTestAccounts(program.platform, program.handle, request.signal)
      .then((loaded) => live() && dispatch({ type: "accountsLoaded", accounts: loaded }))
      .catch((error) => live() && dispatch({ type: "accountsFailed", error: (error as Error).message }));
    return () => request.abort();
  }, [program, dispatch]);

  if (accountsError) {
    return (
      <p className="text-destructive text-xs" role="alert">
        {t("Could not load the test accounts: {error}", { error: accountsError })}
      </p>
    );
  }
  if (!accounts?.length) {
    return (
      <p className="text-muted-foreground text-xs">
        {accounts ? t("No test accounts saved for this program.") : t("Loading…")}
      </p>
    );
  }
  return (
    <div className="grid gap-2">
      <ul className="max-h-48 overflow-y-auto rounded-lg border py-1">
        {accounts.map((account) => (
          <li key={account.id}>
            {/* biome-ignore lint/a11y/noLabelWithoutControl: Checkbox renders the control inside this label. */}
            <label className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-sm hover:bg-accent">
              <Checkbox
                checked={state.accountIDs.has(account.id)}
                onCheckedChange={(checked) =>
                  dispatch({ type: "accountTicked", id: account.id, ticked: checked === true })
                }
              />
              <AccountName account={account} />
            </label>
          </li>
        ))}
      </ul>
    </div>
  );
}
