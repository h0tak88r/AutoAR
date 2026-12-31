"use client";

import * as React from "react";

import { Loader2Icon, OctagonAlertIcon, PaperclipIcon, PlusIcon } from "lucide-react";
import { toast } from "sonner";

import { AttachmentChips } from "@/components/attachment-chips";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/api-fetch";
import { formatShortDateTime, relTime } from "@/lib/format";
import { updateQuery } from "@/lib/navigation";
import type { AnsweredBlocker, Blocker, BlockerHost, ChatAttachment, HuntSignups, HuntTestAccount } from "@/lib/types";

import { SavedAccounts } from "./saved-accounts";

const FOLDED = 3;
const MORE_SIGNUPS = 5; // what AutoAR adds with one click
const HOST_BUTTONS = 3; // more hosts than this are ticked in a list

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
        result: join(
          t("The host is closed for this AutoAi run."),
          !blocker.listed && t("The program does not list it."),
        ),
        need: blocker.call
          ? t(
              "Your decision: Allow lets this AutoAi run test the host and runs the waiting call, Deny keeps it closed.",
            )
          : t("Your decision: Allow lets this AutoAi run test the host, Deny keeps it closed."),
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

// raiseSignups allows the hunt more sign-ups than limit. When that fails, only the answer may
// have been lost: the limit says whether it was raised, and a second try must not raise it twice.
export async function raiseSignups(taskId: string, limit: number): Promise<HuntSignups> {
  try {
    return await api.allowMoreSignups(taskId);
  } catch (e) {
    const now = await api.huntSignups(taskId);
    if (now.limit <= limit) throw e;
    return now;
  }
}

// tellMoreSignups tells the check that ran out of sign-ups that the hunt has more now.
export async function tellMoreSignups(taskId: string, blockerId: string, now: HuntSignups) {
  const answer = `The operator allows this hunt ${MORE_SIGNUPS} more sign-ups. It has ${now.limit - now.used} left: signup_mail gives an address again. Go on with it.`;
  await api.answerBlocker(taskId, blockerId, answer, false);
}

// MoreSignups says how many sign-ups the hunt has used, and allows more once they are used up.
export function MoreSignups({
  signups: { used, limit, max },
  disabled,
  onAllow,
}: {
  signups: HuntSignups;
  disabled: boolean;
  onAllow: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span className="text-muted-foreground tabular-nums">
        {t("{used} of {limit} sign-ups used", { used, limit })}
      </span>
      {used >= limit && limit + MORE_SIGNUPS <= max && (
        <Button size="sm" variant="outline" disabled={disabled} onClick={onAllow}>
          <PlusIcon /> {t("Allow {count} more", { count: MORE_SIGNUPS })}
        </Button>
      )}
    </div>
  );
}

// HostsToOpen offers the closed hosts of a blocker: a few with a button each, more in a list where
// nothing is ticked before the person has read it.
export function HostsToOpen({
  hosts,
  disabled,
  onOpen,
  onOpenSelected,
}: {
  hosts: BlockerHost[];
  disabled: boolean;
  onOpen: (host: string) => void;
  onOpenSelected: (hosts: string[]) => void;
}) {
  const [ticked, setTicked] = React.useState<string[]>([]);
  const says = ({ listed }: BlockerHost) => (listed ? t("The program lists it.") : t("The program does not list it."));
  if (hosts.length <= HOST_BUTTONS) {
    return hosts.map((item) => (
      <div key={item.host} className="flex flex-wrap items-center gap-2 text-sm">
        <Button
          size="sm"
          className="h-auto min-h-7 max-w-full shrink whitespace-normal break-all py-1 text-start"
          disabled={disabled}
          onClick={() => onOpen(item.host)}
        >
          {t("Open {host}", { host: item.host })}
        </Button>
        <span className="text-muted-foreground">{says(item)}</span>
      </div>
    ));
  }
  const selected = hosts.flatMap(({ host }) => (ticked.includes(host) ? [host] : []));
  return (
    <div className="flex flex-col gap-2 text-sm">
      {hosts.map((item) => (
        // biome-ignore lint/a11y/noLabelWithoutControl: Checkbox renders the control inside this label.
        <label key={item.host} className="flex cursor-pointer items-start gap-2">
          <Checkbox
            className="mt-0.5"
            checked={ticked.includes(item.host)}
            disabled={disabled}
            onCheckedChange={(checked) =>
              setTicked((before) => [...before.filter((host) => host !== item.host), ...(checked ? [item.host] : [])])
            }
          />
          <span className="min-w-0 break-all">
            {item.host} <span className="break-normal text-muted-foreground">{says(item)}</span>
          </span>
        </label>
      ))}
      <Button
        size="sm"
        className="w-fit"
        disabled={disabled || selected.length === 0}
        onClick={() => onOpenSelected(selected)}
      >
        {t("Open selected")}
      </Button>
    </div>
  );
}

type BlockersProps = {
  taskId: string;
  /** Paused, queued or ended: an answer waits for the next run. */
  standsStill: boolean;
  /** An admin may give the hunt an account that AutoAR has, and more sign-ups. */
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
  signups,
  onSignups,
  now,
  onChanged,
  onShow,
}: Omit<BlockersProps, "offerSaved"> & {
  blocker: Blocker;
  folded: boolean;
  saved: HuntTestAccount[];
  signups?: HuntSignups;
  onSignups: (signups: HuntSignups) => void;
}) {
  const [answer, setAnswer] = React.useState("");
  const [files, setFiles] = React.useState<ChatAttachment[]>([]);
  const [uploading, setUploading] = React.useState(false);
  const [sending, setSending] = React.useState(false);
  const fileInput = React.useRef<HTMLInputElement>(null);
  const empty = !answer.trim() && files.length === 0;
  const again = blocker.kind === "failed" && empty; // needs no words to run again
  let sendLabel = again ? t("Re-run") : t("Send to the AutoAi run");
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
      const attachments = notNeeded ? [] : files;
      const { saved } = await api.answerBlocker(taskId, blocker.id, answer.trim(), notNeeded, { attachments });
      if (notNeeded) return t("Closed as not needed");
      return saved ? t("Saved for the next run of the AutoAi run") : t("Sent to the AutoAi run");
    });
  const open = (host: string) =>
    run(async () => {
      await api.answerBlocker(taskId, blocker.id, answer.trim(), false, { open: host, attachments: files });
      return t("{host} is open for this AutoAi run", { host });
    });
  const openSelected = (hosts: string[]) =>
    run(async () => {
      const { closed = {} } = await api.answerBlocker(taskId, blocker.id, answer.trim(), false, {
        open_hosts: hosts,
        attachments: files,
      });
      const failed = Object.entries(closed).map(([host, why]) => `${host} (${why})`);
      if (failed.length > 0) toast.warning(t("Did not open: {hosts}", { hosts: failed.join("; ") }));
      return t("Open for this AutoAi run now: {hosts}", {
        hosts: hosts.filter((host) => !(host in closed)).join(", "),
      });
    });
  const allowMore = () =>
    run(async () => {
      const more = await raiseSignups(taskId, signups?.limit ?? 0);
      onSignups(more); // first: when the answer fails, a second click must not allow 5 more again
      await tellMoreSignups(taskId, blocker.id, more);
      return t("The AutoAi run has {count} more sign-ups", { count: MORE_SIGNUPS });
    });
  // As in the chat of the hunt: the files are there for its agents at once, and the answer names them.
  const upload = async (picked: File[]) => {
    if (picked.length === 0) return;
    setUploading(true);
    try {
      const { attachments } = await api.chatUpload("task", taskId, picked);
      setFiles((before) => [...before, ...attachments]);
    } catch (e) {
      toast.error(t("Upload failed: {error}", { error: (e as Error).message }));
    }
    setUploading(false);
  };
  const decide = (decision: "allowed" | "denied") =>
    run(async () => {
      await api.interceptDecide(Number(blocker.id), decision);
      return decision === "allowed" ? t("Allowed") : t("Denied");
    });
  const give = (account: HuntTestAccount) =>
    run(async () => {
      await giveAccount(taskId, blocker.id, account);
      return t("The AutoAi run has the account");
    });
  const { result, need } = blockerTexts(blocker, standsStill);
  const closedHosts = blocker.hosts ?? (blocker.host ? [{ host: blocker.host, listed: blocker.listed }] : []);

  return (
    // A row with words or files in it stays when newer blockers push it under the fold.
    <li className={folded && empty && !uploading ? "hidden" : "flex flex-col gap-2 border-t px-4 py-3"}>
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
      {blocker.kind !== "host" && closedHosts.length > 0 && (
        <HostsToOpen
          hosts={closedHosts}
          disabled={sending || uploading}
          onOpen={(host) => void open(host)}
          onOpenSelected={(hosts) => void openSelected(hosts)}
        />
      )}
      {blocker.signups && signups && (
        <MoreSignups signups={signups} disabled={sending} onAllow={() => void allowMore()} />
      )}
      <AttachmentChips
        attachments={files}
        onRemove={(path) => setFiles((before) => before.filter((file) => file.path !== path))}
      />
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
          <input
            ref={fileInput}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              const picked = Array.from(e.target.files ?? []); // the list is emptied with the value
              e.target.value = "";
              void upload(picked);
            }}
          />
          <Button
            size="icon-sm"
            variant="ghost"
            disabled={sending || uploading}
            onClick={() => fileInput.current?.click()}
            title={t("Upload file")}
            aria-label={t("Upload file")}
          >
            {uploading ? <Loader2Icon className="animate-spin" /> : <PaperclipIcon />}
          </Button>
          <Button size="sm" disabled={sending || uploading || (empty && !again)} onClick={() => void send(false)}>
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

function AnsweredRow({
  item,
  taskId,
  standsStill,
  offerSaved,
  now,
  onChanged,
}: {
  item: AnsweredBlocker;
  taskId: string;
  standsStill: boolean;
  offerSaved: boolean;
  now: number;
  onChanged: () => Promise<void>;
}) {
  const [answering, setAnswering] = React.useState(false);
  const [answer, setAnswer] = React.useState(item.answer ?? "");
  const [files, setFiles] = React.useState<ChatAttachment[]>([]);
  const [uploading, setUploading] = React.useState(false);
  const [sending, setSending] = React.useState(false);
  const fileInput = React.useRef<HTMLInputElement>(null);
  const empty = !answer.trim() && files.length === 0;
  const sendLabel = standsStill ? t("Save for when it runs again") : t("Send to the AutoAi run");

  const run = async (action: () => Promise<string>) => {
    setSending(true);
    try {
      toast.success(await action());
      setAnswering(false);
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
    await onChanged(); // also after an error: someone else may have changed it
    setSending(false);
  };
  const change = (notNeeded: boolean) =>
    run(async () => {
      const attachments = notNeeded ? [] : files;
      const { saved } = await api.answerBlocker(taskId, item.id, answer.trim(), notNeeded, {
        reopen: true,
        attachments,
      });
      if (notNeeded) return t("Closed as not needed");
      return saved ? t("Saved for the next run of the AutoAi run") : t("Sent to the AutoAi run");
    });
  const openAgain = () =>
    run(async () => {
      await api.reopenBlocker(taskId, item.id);
      return t("The blocker is open again");
    });
  const upload = async (picked: File[]) => {
    if (picked.length === 0) return;
    setUploading(true);
    try {
      const { attachments } = await api.chatUpload("task", taskId, picked);
      setFiles((before) => [...before, ...attachments]);
    } catch (e) {
      toast.error(t("Upload failed: {error}", { error: (e as Error).message }));
    }
    setUploading(false);
  };

  return (
    <li className="flex flex-col gap-2 border-t px-4 py-3 text-sm">
      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-muted-foreground text-xs">
        <span className="shrink-0 rounded bg-orange-500/15 px-1.5 py-0.5 font-medium text-orange-700 dark:text-orange-400">
          {KIND_LABEL[item.kind]}
        </span>
        <span className="min-w-0 break-words text-foreground">{item.text}</span>
        <span className="ms-auto shrink-0">{relTime(Date.parse(item.at), now)}</span>
        {item.by && <span className="shrink-0">{t("by {name}", { name: item.by })}</span>}
      </div>
      <div className="min-w-0 whitespace-pre-wrap break-words">{item.not_needed ? t("Not needed") : item.answer}</div>
      {offerSaved && (
        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="outline"
            disabled={sending || uploading}
            onClick={() => {
              setAnswer(item.answer ?? "");
              setFiles([]);
              setAnswering(true);
            }}
          >
            {t("Change answer")}
          </Button>
          <Button size="sm" variant="ghost" disabled={sending || uploading} onClick={() => void openAgain()}>
            {t("Open again")}
          </Button>
        </div>
      )}
      {offerSaved && answering && (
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
          <input
            ref={fileInput}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              const picked = Array.from(e.target.files ?? []); // the list is emptied with the value
              e.target.value = "";
              void upload(picked);
            }}
          />
          <Button
            size="icon-sm"
            variant="ghost"
            disabled={sending || uploading}
            onClick={() => fileInput.current?.click()}
            title={t("Upload file")}
            aria-label={t("Upload file")}
          >
            {uploading ? <Loader2Icon className="animate-spin" /> : <PaperclipIcon />}
          </Button>
          <Button size="sm" disabled={sending || uploading || empty} onClick={() => void change(false)}>
            {sendLabel}
          </Button>
          <Button size="sm" variant="outline" disabled={sending} onClick={() => void change(true)}>
            {t("Not needed")}
          </Button>
        </div>
      )}
    </li>
  );
}

// Blockers is what stopped checks of a hunt until a person does something about it. The answer
// goes back into the hunt; what was solved stays in the broadcast, under the filter Blocker.
export function Blockers({
  blockers,
  answered = [],
  offerSaved,
  ...props
}: BlockersProps & { blockers: Blocker[]; answered?: AnsweredBlocker[] }) {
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
  const [signups, setSignups] = React.useState<HuntSignups>();
  const usedUp = offerSaved ? blockers.flatMap((b) => (b.signups ? [b.id] : [])).join() : "";
  React.useEffect(() => {
    if (!usedUp) return;
    let live = true;
    let again: ReturnType<typeof setTimeout>;
    const ask = () =>
      api
        .huntSignups(taskId)
        .then((left) => live && setSignups(left))
        .catch((e) => {
          // 404: this hunt may not sign up.
          if (live && !(e instanceof ApiError && e.status === 404)) again = setTimeout(() => void ask(), 10_000);
        });
    void ask();
    return () => {
      live = false;
      clearTimeout(again);
    };
  }, [taskId, usedUp]);
  if (blockers.length === 0 && answered.length === 0) return null;
  return (
    <section className="-mb-(--card-spacing) border-b bg-orange-500/5">
      {blockers.length > 0 && (
        <>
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
                signups={offerSaved ? signups : undefined}
                onSignups={setSignups}
                {...props}
              />
            ))}
          </ul>
          {blockers.length > FOLDED && (
            <Button variant="ghost" size="sm" className="w-full rounded-none border-t" onClick={() => setAll(!all)}>
              {all ? t("Collapse") : t("Show all {count}", { count: blockers.length })}
            </Button>
          )}
        </>
      )}
      {answered.length > 0 && (
        <details className="border-t">
          <summary className="cursor-pointer px-4 py-2 text-muted-foreground text-xs">
            {t("Answered ({count})", { count: answered.length })}
          </summary>
          <ul>
            {answered.map((item) => (
              <AnsweredRow
                key={item.kind + item.id}
                item={item}
                taskId={props.taskId}
                standsStill={props.standsStill}
                offerSaved={offerSaved}
                now={props.now}
                onChanged={props.onChanged}
              />
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
