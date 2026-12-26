"use client";

import * as React from "react";

import { OctagonAlertIcon, PlusIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime, relTime } from "@/lib/format";
import { updateQuery } from "@/lib/navigation";
import type { Blocker, HuntTestAccount } from "@/lib/types";

import { SavedAccounts } from "./saved-accounts";

const FOLDED = 3;

const KIND_LABEL: Record<Blocker["kind"], string> = {
  question: t("Question"),
  failed: t("Error"),
  fact: t("Blocked"),
  host: t("Host"),
};

function join(...sentences: (string | false | undefined)[]): string {
  return sentences.filter(Boolean).join(" ");
}

// What the check got, and what it needs from a person.
function blockerTexts(blocker: Blocker, standsStill: boolean): { result: string; need: string } {
  switch (blocker.kind) {
    case "question":
      return {
        result:
          blocker.until && !standsStill
            ? t("The check waits. Without an answer it goes on at {time}.", {
                time: formatShortDateTime(blocker.until, { seconds: false }),
              })
            : t("The check waits for your answer."),
        need: blocker.text,
      };
    case "failed":
      return {
        result:
          blocker.text === "llm_quota_exhausted"
            ? t("Configuration chain quota exhausted")
            : blocker.text || t("The check ended with an error."),
        need: t("Run it again, or say what it should know."),
      };
    case "host":
      return {
        result: join(t("The host is closed for this hunt."), !blocker.listed && t("The program does not list it.")),
        need: blocker.call
          ? t("One click that opens it for this hunt and lets this call run, if it still waits.")
          : t("One click that opens it for this hunt."),
      };
    default:
      return { result: blocker.text, need: blocker.needs ?? t("Say how to go on, or close it as not needed.") };
  }
}

function Line({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-x-2 sm:grid-cols-[4.5rem_minmax(0,1fr)]">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="max-h-48 min-w-0 overflow-y-auto whitespace-pre-wrap break-words">{children}</dd>
    </div>
  );
}

// accountsFor are the accounts whose login a blocker names, on the host it names when there are
// several; all of them when it names none. One that AutoAR would refuse is left out.
export function accountsFor(blocker: Blocker, saved: HuntTestAccount[]): HuntTestAccount[] {
  const accounts = saved.filter((account) => account.fits !== false);
  const need = `${blocker.text} ${blocker.needs ?? ""}`.toLowerCase();
  const words = need.split(/[\s,;"'`()<>]+/).map((word) => word.replace(/[.:!?]+$/, ""));
  const named = accounts.filter((account) => words.includes(account.login.toLowerCase()));
  const there = named.filter((account) => need.includes(account.host.toLowerCase()));
  if (there.length > 0) return there;
  return named.length > 0 ? named : accounts;
}

// giveAccount adds an account to the hunt and tells the check that waited for it. The words are
// for the agents, so in English like all they read.
export async function giveAccount(taskId: string, blockerId: string, account: HuntTestAccount) {
  await api.addSavedTaskAccount(taskId, account.id);
  const answer = `The account you need for ${account.host} is now among the test accounts of this hunt: list_task_credentials shows it. Go on with it.`;
  await api.answerBlocker(taskId, blockerId, answer, false);
}

// GiveAccount gives the hunt a test account that AutoAR has: with one click when only one fits.
export function GiveAccount({
  accounts,
  disabled,
  onGive,
}: {
  accounts: HuntTestAccount[];
  disabled: boolean;
  onGive: (account: HuntTestAccount) => void;
}) {
  if (accounts.length !== 1) {
    return (
      <SavedAccounts
        accounts={accounts}
        error=""
        disabled={disabled}
        onAdd={(id) => {
          const account = accounts.find((a) => a.id === id);
          if (account) onGive(account);
        }}
      />
    );
  }
  const [account] = accounts;
  return (
    <Button
      size="sm"
      variant="outline"
      className="w-fit max-w-full"
      disabled={disabled}
      title={`${account.host}. ${t("The agents sign in with it, so its password is sent to the AI models.")}`}
      onClick={() => onGive(account)}
    >
      <PlusIcon /> <span className="truncate">{t("Give it {login}", { login: account.login })}</span>
    </Button>
  );
}

type BlockersProps = {
  taskId: string;
  /** Paused, queued or ended: an answer waits for the next run. */
  standsStill: boolean;
  /** An admin may give the hunt an account that AutoAR has. */
  offerSaved: boolean;
  now: number;
  onChanged: () => Promise<void>;
  /** Finds a node in the broadcast below. */
  onShow: (id: string) => void;
};

function BlockerRow({
  blocker,
  folded,
  taskId,
  standsStill,
  saved,
  now,
  onChanged,
  onShow,
}: Omit<BlockersProps, "offerSaved"> & { blocker: Blocker; folded: boolean; saved: HuntTestAccount[] }) {
  const [answer, setAnswer] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const again = blocker.kind === "failed" && !answer.trim(); // needs no words to run again
  let sendLabel = again ? t("Re-run") : t("Send to the hunt");
  if (standsStill) sendLabel = t("Save for when it runs again");

  const run = async (action: () => Promise<string>) => {
    setSending(true);
    try {
      toast.success(await action());
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
    await onChanged(); // also after an error: someone else may have answered it
    setSending(false);
  };
  const send = (notNeeded: boolean) =>
    run(async () => {
      const { saved } = await api.answerBlocker(taskId, blocker.id, answer.trim(), notNeeded);
      if (notNeeded) return t("Closed as not needed");
      return saved ? t("Saved for the next run of the hunt") : t("Sent to the hunt");
    });
  const decide = (decision: "allowed" | "denied") =>
    run(async () => {
      await api.interceptDecide(Number(blocker.id), decision);
      return decision === "allowed" ? t("Allowed") : t("Denied");
    });
  const give = (account: HuntTestAccount) =>
    run(async () => {
      await giveAccount(taskId, blocker.id, account);
      return t("The hunt has the account");
    });
  const { result, need } = blockerTexts(blocker, standsStill);

  return (
    // A row with words in it stays when newer blockers push it under the fold.
    <li className={folded && !answer ? "hidden" : "flex flex-col gap-2 border-t px-4 py-3"}>
      <div className="flex min-w-0 items-center gap-3 text-muted-foreground text-xs">
        <span className="shrink-0 rounded bg-orange-500/15 px-1.5 py-0.5 font-medium text-orange-700 dark:text-orange-400">
          {KIND_LABEL[blocker.kind]}
        </span>
        {blocker.kind === "fact" && (
          <button
            type="button"
            className="shrink-0 underline-offset-2 hover:text-foreground hover:underline"
            onClick={() => onShow(blocker.id)}
          >
            {t("Fact")} #{blocker.id}
          </button>
        )}
        <span className="ms-auto shrink-0">{relTime(Date.parse(blocker.since), now)}</span>
      </div>
      <dl className="flex flex-col gap-1 text-sm">
        {blocker.kind === "host" && (
          <Line label={t("Tried:")}>
            {t("Connect to {host}", { host: blocker.host ?? "" })}
            {blocker.text && `: ${blocker.text}`}
          </Line>
        )}
        {blocker.call && (
          <Line label={t("Call:")}>
            <code className="text-xs">{blocker.call}</code>
          </Line>
        )}
        {blocker.intent_id && (
          <Line label={t("Tried:")}>
            <button
              type="button"
              className="text-start underline-offset-2 hover:underline"
              onClick={() => updateQuery({ tab: "sessions", session: `intent:${blocker.intent_id}` })}
            >
              {t("Intent")} #{blocker.intent_id} {blocker.intent}
            </button>
          </Line>
        )}
        <Line label={t("Result:")}>{result}</Line>
        <Line label={t("I need:")}>
          <span className="font-medium">{need}</span>
        </Line>
        {blocker.same && (
          <Line label={t("Also settles:")}>
            {blocker.same.map((id) => (
              <button
                key={id}
                type="button"
                className="me-2 underline-offset-2 hover:underline"
                onClick={() => onShow(id)}
              >
                #{id}
              </button>
            ))}
          </Line>
        )}
      </dl>
      {blocker.account && (
        <GiveAccount
          accounts={accountsFor(blocker, saved)}
          disabled={sending}
          onGive={(account) => void give(account)}
        />
      )}
      {blocker.kind === "host" ? (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" disabled={sending} onClick={() => void decide("allowed")}>
            {t("Allow")}
          </Button>
          <Button size="sm" variant="outline" disabled={sending} onClick={() => void decide("denied")}>
            {t("Deny")}
          </Button>
        </div>
      ) : (
        <div className="flex flex-wrap items-end gap-2">
          <Textarea
            rows={1}
            maxLength={4000}
            className="min-h-8 min-w-48 flex-1 basis-72 py-1.5"
            value={answer}
            onChange={(e) => setAnswer(e.target.value)}
            placeholder={t("What did you do or what should it know?")}
            aria-label={t("What did you do or what should it know?")}
          />
          <Button size="sm" disabled={sending || (!answer.trim() && !again)} onClick={() => void send(false)}>
            {sendLabel}
          </Button>
          <Button size="sm" variant="outline" disabled={sending} onClick={() => void send(true)}>
            {t("Not needed")}
          </Button>
        </div>
      )}
    </li>
  );
}

// Blockers is what stopped checks of a hunt until a person does something about it. The answer
// goes back into the hunt; what was solved stays in the broadcast, under the filter Blocker.
export function Blockers({ blockers, offerSaved, ...props }: BlockersProps & { blockers: Blocker[] }) {
  const [all, setAll] = React.useState(false);
  const [saved, setSaved] = React.useState<HuntTestAccount[]>([]);
  const { taskId } = props;
  // Asked again when another check needs an account: the one before may have got the last.
  const wanting = offerSaved ? blockers.flatMap((b) => (b.account ? [b.id] : [])).join() : "";
  React.useEffect(() => {
    if (!wanting) return;
    let live = true;
    api
      .savedTaskAccounts(taskId)
      .then((accounts) => live && setSaved(accounts))
      .catch(() => undefined); // the answer in words still works
    return () => {
      live = false;
    };
  }, [taskId, wanting]);
  if (blockers.length === 0) return null;
  return (
    <section className="-mb-(--card-spacing) border-b bg-orange-500/5">
      <h2 className="flex items-center gap-2 px-4 py-2.5 font-medium text-sm">
        <OctagonAlertIcon className="size-4 text-orange-500" />
        {t("Blockers")}
        <span className="text-muted-foreground tabular-nums">{blockers.length}</span>
      </h2>
      <ul>
        {blockers.map((blocker, i) => (
          <BlockerRow
            key={blocker.kind + blocker.id}
            blocker={blocker}
            folded={!all && i >= FOLDED}
            saved={offerSaved ? saved : []}
            {...props}
          />
        ))}
      </ul>
      {blockers.length > FOLDED && (
        <Button variant="ghost" size="sm" className="w-full rounded-none border-t" onClick={() => setAll(!all)}>
          {all ? t("Collapse") : t("Show all {count}", { count: blockers.length })}
        </Button>
      )}
    </section>
  );
}
