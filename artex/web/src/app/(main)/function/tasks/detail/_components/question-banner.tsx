"use client";

import { useEffect, useState } from "react";

import { MessageCircleQuestionIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { updateQuery } from "@/lib/navigation";
import { setVisibleInterval } from "@/lib/polling";
import type { WorkerQuestion } from "@/lib/types";
import { cn } from "@/lib/utils";

// QuestionBanner shows what workers asked a person, or what the whole hunt waits for. Such
// a worker stands still, and often the whole hunt with it, until someone answers in its session.
export function QuestionBanner({ taskId, openSession }: { taskId: string; openSession: string }) {
  const [questions, setQuestions] = useState<readonly WorkerQuestion[]>([]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: openSession is an explicit reload trigger.
  useEffect(() => {
    let live = true;
    const load = () =>
      api
        .workingAgents(taskId)
        .then((next) => live && setQuestions(next.questions ?? []))
        .catch(() => undefined); // keep the last answer
    void load();
    const stop = setVisibleInterval(load, 10_000);
    return () => {
      live = false;
      stop();
    };
  }, [taskId, openSession]);

  return <QuestionList questions={questions} openSession={openSession} />;
}

export function QuestionList({
  questions,
  openSession,
}: {
  questions: readonly WorkerQuestion[];
  openSession: string;
}) {
  // A worker's question stands in its own session. What the hunt waits for stands only here,
  // so it stays, in full, while its answer is written.
  const shown = questions.filter((q) => q.key !== openSession || !q.key.startsWith("intent:"));
  if (shown.length === 0) return null;
  return (
    <div
      role="alert"
      className="fade-in slide-in-from-top-1 grid max-h-32 shrink-0 animate-in gap-1.5 overflow-y-auto border-amber-500/40 border-b bg-amber-500/10 px-4 py-1.5 text-amber-900 text-xs duration-200 dark:text-amber-200"
    >
      {shown.map((q) => (
        <div key={q.key} className="flex items-center gap-2">
          <MessageCircleQuestionIcon className="size-3.5 shrink-0" />
          <p className={cn("min-w-0 flex-1 break-words", q.key !== openSession && "line-clamp-2")} title={q.text}>
            <span className="font-semibold">
              {q.key.startsWith("intent:")
                ? t("A worker waits for your answer:")
                : t("The hunt waits for your answer:")}
            </span>{" "}
            {q.text}
          </p>
          {q.key !== openSession && (
            <Button size="xs" variant="outline" onClick={() => updateQuery({ tab: "sessions", session: q.key })}>
              {t("Answer")}
            </Button>
          )}
        </div>
      ))}
    </div>
  );
}
