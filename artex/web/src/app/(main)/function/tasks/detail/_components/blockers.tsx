"use client";

import * as React from "react";

import { OctagonAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { relTime } from "@/lib/format";
import { updateQuery } from "@/lib/navigation";
import type { Blocker } from "@/lib/types";

const FOLDED = 3;

const KIND_LABEL: Record<Blocker["kind"], string> = {
  question: t("Question"),
  failed: t("Error"),
  fact: t("Blocked"),
};

function blockerText(blocker: Blocker): string {
  if (blocker.text === "llm_quota_exhausted") return t("Configuration chain quota exhausted");
  return blocker.text || t("The check ended with an error.");
}

type BlockersProps = {
  taskId: string;
  /** Paused, queued or ended: an answer waits for the next run. */
  standsStill: boolean;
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
  now,
  onChanged,
  onShow,
}: BlockersProps & { blocker: Blocker; folded: boolean }) {
  const [answer, setAnswer] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const again = blocker.kind === "failed" && !answer.trim(); // needs no words to run again
  let sendLabel = again ? t("Re-run") : t("Send to the hunt");
  if (standsStill) sendLabel = t("Save for when it runs again");

  const send = async (notNeeded: boolean) => {
    setSending(true);
    try {
      const { saved } = await api.answerBlocker(taskId, blocker.id, answer.trim(), notNeeded);
      if (notNeeded) toast.success(t("Closed as not needed"));
      else toast.success(saved ? t("Saved for the next run of the hunt") : t("Sent to the hunt"));
      await onChanged();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
      await onChanged(); // someone else may have answered it
    } finally {
      setSending(false);
    }
  };

  return (
    // A row with words in it stays when newer blockers push it under the fold.
    <li className={folded && !answer ? "hidden" : "flex flex-col gap-2 border-t px-4 py-3"}>
      <div className="flex min-w-0 items-center gap-3 text-muted-foreground text-xs">
        <span className="shrink-0 rounded bg-orange-500/15 px-1.5 py-0.5 font-medium text-orange-700 dark:text-orange-400">
          {KIND_LABEL[blocker.kind]}
        </span>
        {blocker.intent_id && (
          <button
            type="button"
            className="min-w-0 truncate underline-offset-2 hover:text-foreground hover:underline"
            title={blocker.intent}
            onClick={() => updateQuery({ tab: "sessions", session: `intent:${blocker.intent_id}` })}
          >
            {t("Intent")} #{blocker.intent_id} {blocker.intent}
          </button>
        )}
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
      <p className="max-h-48 overflow-y-auto whitespace-pre-wrap break-words text-sm">{blockerText(blocker)}</p>
      {blocker.needs && (
        <p className="break-words text-sm">
          <span className="font-medium">{t("Needed:")}</span> {blocker.needs}
        </p>
      )}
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
    </li>
  );
}

// Blockers is what stopped checks of a hunt until a person does something about it. The answer
// goes back into the hunt; what was solved stays in the broadcast, under the filter Blocker.
export function Blockers({ blockers, ...props }: BlockersProps & { blockers: Blocker[] }) {
  const [all, setAll] = React.useState(false);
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
          <BlockerRow key={blocker.id} blocker={blocker} folded={!all && i >= FOLDED} {...props} />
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
