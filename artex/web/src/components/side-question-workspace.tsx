"use client";

import { type ReactNode, useCallback, useLayoutEffect, useRef } from "react";

import { ArrowUpIcon, MessageCircleQuestionIcon, SquareIcon, Trash2Icon, XIcon } from "lucide-react";

import { Markdown } from "@/components/markdown";
import { ScrollToBottomButton, useStickyBottomScroll } from "@/components/scroll-to-bottom-button";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Drawer, DrawerContent, DrawerDescription, DrawerHeader, DrawerTitle } from "@/components/ui/drawer";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupTextarea } from "@/components/ui/input-group";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Skeleton } from "@/components/ui/skeleton";
import { useIsMobile } from "@/hooks/use-mobile";
import type { SideQuestions } from "@/hooks/use-side-questions";
import { intlLocale, t } from "@/i18n";
import { cn } from "@/lib/utils";

type ComposerLayout = "inline" | "stacked";

const preparationLabels = {
  preparing: t("Preparing context…"),
  summarizing_history: t("Summarizing earlier side Q&A…"),
  compressing_snapshot: t("Compressing the side-question context copy…"),
  retrying: t("Model context exceeded, shrinking and retrying…"),
  answering: t("Answering…"),
};

export function SideQuestionButton({ side }: { side: SideQuestions }) {
  if (!side.enabled) return null;
  return (
    <Button variant="outline" size="sm" onClick={() => side.setOpen(true)} title={t("/btw side question")}>
      <MessageCircleQuestionIcon data-icon="inline-start" />
      {t("Side question")}
    </Button>
  );
}

function SidePanel({
  side,
  label,
  composerLayout,
}: {
  side: SideQuestions;
  label: string;
  composerLayout: ComposerLayout;
}) {
  const inlineComposer = composerLayout === "inline";
  const viewport = useRef<HTMLDivElement>(null);
  const contentRef = useRef<HTMLDivElement>(null);
  const getViewport = useCallback(() => viewport.current, []);
  const { showScrollToBottom, scrollToBottom, resetToBottom, syncBottom } = useStickyBottomScroll({
    getViewport,
    contentRef,
    threshold: 80,
  });
  const tail = side.items.at(-1);
  useLayoutEffect(() => {
    resetToBottom();
  }, [resetToBottom]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: New cumulative text scrolls only readers who remain at the bottom.
  useLayoutEffect(() => {
    syncBottom();
  }, [tail?.answer, tail?.id, side.items.length, side.loading, syncBottom]);
  const status = {
    running: t("Answering"),
    completed: t("Completed"),
    failed: t("Failed"),
    cancelled: t("Stopped"),
    interrupted: t("Interrupted"),
  };
  return (
    <section className="flex h-full min-h-0 flex-col bg-background" aria-label={t("Side question panel")}>
      <div className="flex items-center gap-2 border-b p-3">
        <div className="min-w-0 flex-1">
          <p className="font-medium">
            {t("Side question")} <span className="text-muted-foreground">/btw</span>
          </p>
          <p className="truncate text-muted-foreground text-xs">{label}</p>
        </div>
        {/* Expiry or another tab can replace the history while the dialog is open. */}
        <AlertDialog key={tail?.id}>
          <AlertDialogTrigger asChild>
            <Button
              variant="ghost"
              size="icon-sm"
              disabled={!side.items.length || side.busy}
              aria-label={t("Clear side-question history")}
            >
              <Trash2Icon />
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{t("Clear side-question history?")}</AlertDialogTitle>
              <AlertDialogDescription>
                {t(
                  "Deletes this agent's side Q&A and stops any answer still being generated. The main session and context snapshot are kept.",
                )}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
              <AlertDialogAction onClick={() => void side.clear()}>{t("Clear history")}</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={() => side.setOpen(false)}
          aria-label={t("Close side-question panel")}
        >
          <XIcon />
        </Button>
      </div>
      <div className="border-b px-3 py-2 text-muted-foreground text-xs">
        {side.snapshot ? (
          <>
            <p>{side.snapshot.model.model}</p>
            <p>
              {t("Context updated {time}", { time: new Date(side.snapshot.captured_at).toLocaleString(intlLocale) })}
            </p>
          </>
        ) : (
          t("Ask anytime after the main agent's first run")
        )}
      </div>
      <div className="relative flex min-h-0 min-w-0 flex-1 flex-col">
        <div ref={viewport} className="min-h-0 flex-1 overflow-y-auto p-3">
          <div ref={contentRef}>
            {side.nextCursor > 0 && (
              <Button variant="ghost" size="sm" onClick={() => void side.load(side.nextCursor)}>
                {t("Load earlier side Q&A")}
              </Button>
            )}
            {side.loading && <Skeleton className="h-16 w-full" />}
            {!side.loading && side.items.length === 0 && (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("Ask a question anytime")}</EmptyTitle>
                  <EmptyDescription>
                    {t("Answered from the current agent's context while the main AutoAi run keeps running.")}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            )}
            <div className="flex flex-col gap-5">
              {side.items.map((item) => (
                <article key={item.id} className="flex min-w-0 flex-col gap-2">
                  <div className="whitespace-pre-wrap break-words rounded-lg bg-muted p-3 text-sm">{item.question}</div>
                  <div className="flex flex-wrap items-center gap-2 text-muted-foreground text-xs">
                    <Badge variant="secondary">{status[item.status]}</Badge>
                    <span className="truncate">{item.model.model}</span>
                    <time dateTime={item.snapshot_at} title={new Date(item.snapshot_at).toLocaleString(intlLocale)}>
                      {t("Context {time}", { time: new Date(item.snapshot_at).toLocaleTimeString(intlLocale) })}
                    </time>
                  </div>
                  {item.context?.estimated_input_tokens != null && (
                    <p className="text-muted-foreground text-xs">
                      {t("Last {count} Q&A exchanges verbatim", { count: item.context.recent_exchanges })}
                      {item.context.history_summarized && ` · ${t("earlier Q&A summarized")}`}
                      {item.context.snapshot_summarized && ` · ${t("uses the main-context digest")}`}
                    </p>
                  )}
                  {item.answer && <Markdown text={item.answer} />}
                  {!item.answer && item.status === "running" && (
                    <p role="status" className="text-muted-foreground text-sm">
                      {preparationLabels[item.context?.phase ?? "answering"]}
                    </p>
                  )}
                  {item.error && (
                    <Alert variant="destructive">
                      <AlertDescription>{item.error}</AlertDescription>
                    </Alert>
                  )}
                </article>
              ))}
            </div>
          </div>
        </div>
        <ScrollToBottomButton visible={showScrollToBottom} onClick={scrollToBottom} />
      </div>
      <div className="shrink-0 border-t p-3">
        {(side.error || side.snapshot?.reason) && (
          <Alert variant="destructive" className="mb-2">
            <AlertDescription>{side.error || side.snapshot?.reason}</AlertDescription>
          </Alert>
        )}
        <InputGroup
          className={cn(
            inlineComposer ? "min-h-10" : "min-h-9",
            "has-disabled:bg-transparent has-disabled:opacity-100 dark:has-disabled:bg-input/30",
          )}
        >
          <InputGroupTextarea
            rows={1}
            className={cn("overflow-y-auto", inlineComposer ? "max-h-40 min-h-0" : "max-h-36 min-h-9")}
            aria-label={t("Side question")}
            placeholder={t("Ask about the current context…")}
            value={side.draft}
            maxLength={4000}
            disabled={side.busy}
            onChange={(event) => side.setDraft(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
                event.preventDefault();
                void side.ask(side.draft);
              }
            }}
          />
          <InputGroupAddon align={inlineComposer ? "inline-end" : "block-end"}>
            {!inlineComposer && (
              <span className="text-muted-foreground text-xs">{t("Standalone Q&A · No tool execution")}</span>
            )}
            {side.running ? (
              <InputGroupButton
                className="ms-auto"
                variant="destructive"
                size="icon-xs"
                onClick={() => void side.stop()}
                aria-label={t("Stop the side answer")}
              >
                <SquareIcon />
              </InputGroupButton>
            ) : (
              <InputGroupButton
                className="ms-auto"
                variant="default"
                size="icon-xs"
                onClick={() => void side.ask(side.draft)}
                disabled={side.busy || !side.draft.trim() || !side.snapshot?.available}
                aria-label={t("Send side question")}
              >
                <ArrowUpIcon />
              </InputGroupButton>
            )}
          </InputGroupAddon>
        </InputGroup>
      </div>
      {inlineComposer && (
        <div className="shrink-0 truncate px-3 pt-0.5 pb-1 text-muted-foreground text-xs">
          {t("Standalone Q&A · No tool execution")}
        </div>
      )}
    </section>
  );
}

export function SideQuestionWorkspace({
  side,
  label,
  children,
  composerLayout = "stacked",
}: {
  side: SideQuestions;
  label: string;
  children: ReactNode;
  composerLayout?: ComposerLayout;
}) {
  const mobile = useIsMobile();
  return (
    <>
      <ResizablePanelGroup orientation="horizontal" className="min-h-0 min-w-0 flex-1">
        <ResizablePanel id="main-conversation" minSize="35%" className="flex min-h-0 min-w-0 flex-col">
          {children}
        </ResizablePanel>
        {side.open && side.enabled && !mobile && (
          <>
            <ResizableHandle withHandle />
            <ResizablePanel id="side-question" defaultSize="38%" minSize="280px" maxSize="65%">
              <SidePanel side={side} label={label} composerLayout={composerLayout} />
            </ResizablePanel>
          </>
        )}
      </ResizablePanelGroup>
      <Drawer open={mobile && side.open && side.enabled} onOpenChange={side.setOpen}>
        <DrawerContent className="h-[85svh]">
          <DrawerHeader className="sr-only">
            <DrawerTitle>{t("Side question")}</DrawerTitle>
            <DrawerDescription>{t("Standalone Q&A for {label}", { label })}</DrawerDescription>
          </DrawerHeader>
          <SidePanel side={side} label={label} composerLayout={composerLayout} />
        </DrawerContent>
      </Drawer>
    </>
  );
}
