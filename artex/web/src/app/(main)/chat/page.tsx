"use client";

import * as React from "react";

import {
  ArrowUpIcon,
  Bot,
  ChevronDownIcon,
  ChevronRightIcon,
  ListChecksIcon,
  Loader2Icon,
  MoreHorizontalIcon,
  PaperclipIcon,
  PencilIcon,
  PinIcon,
  PinOffIcon,
  PlusIcon,
  Square,
  Trash2Icon,
  XIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ApprovalExecutionFocus, useApprovalFocus, useApprovalHistory } from "@/components/approval-execution-focus";
import { MentionTextarea } from "@/components/mention-textarea";
import { ScrollToBottomButton, useStickyBottomScroll } from "@/components/scroll-to-bottom-button";
import { SideQuestionButton, SideQuestionWorkspace } from "@/components/side-question-workspace";
import { TodoPopover } from "@/components/todo-popover";
import { Transcript } from "@/components/transcript";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { useAnsweredModel } from "@/hooks/use-answered-model";
import { useCurrentUser } from "@/hooks/use-current-user";
import { useQueryState } from "@/hooks/use-query-state";
import { useSideQuestions } from "@/hooks/use-side-questions";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { nextSelectedIdForAgentFilter, resolveDraftAgentKey } from "@/lib/chat-agent-filter";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import { formatBytes, formatTokens } from "@/lib/format";
import { getLocalStorageValue, removeLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { updateQuery } from "@/lib/navigation";
import { conversationPollDelay } from "@/lib/polling";
import { isAdmin } from "@/lib/roles";
import { isBtwCommand } from "@/lib/side-questions";
import type { Activity, Agent, ChatAttachment, Conversation, LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  type ComposerDraft,
  chatPageReducer,
  conversationIsPinned,
  initChatPageState,
} from "./_state/chat-page.reducer";
import { chatViewReducer, initChatViewState } from "./_state/chat-view.reducer";
import { draftChatReducer, initialDraftChatState } from "./_state/draft-chat.reducer";

// HISTORY_PAGE is how many steps one history page loads: the latest page on open,
// then one more page each time the user scrolls to the top. Kept modest so a long
// thread stays snappy (only ~a page of rows is in the DOM until you scroll up).
const HISTORY_PAGE = 200;

// Which agent groups the user has collapsed in the left rail. Persisted so the
// rail looks the same after a reload; unknown keys are harmless (a deleted agent
// simply never renders a group again).
const COLLAPSED_AGENTS_KEY = "artex.chat.collapsed-agents";
// The conversation that was open when the user last left the chat page. The
// sidebar links to a bare /chat, so without this, coming back from another page
// always lands on the empty draft view. A ?c= in the URL takes precedence.
const LAST_CONVERSATION_KEY = "artex.chat.last-conversation";

// AgentGroup is one collapsible section of the left rail: all unpinned
// conversations of a single agent, newest activity first.
interface AgentGroup {
  key: string;
  name: string;
  conversations: Conversation[];
  runningCount: number;
}

// groupByAgent buckets conversations by agent, preserving the incoming order
// both inside a group and across groups. The server already sorts by updated_at
// DESC, so first-appearance order == most-recently-active group first.
function groupByAgent(conversations: Conversation[], agentByKey: Map<string, Agent>): AgentGroup[] {
  const groups = new Map<string, AgentGroup>();
  for (const conversation of conversations) {
    let group = groups.get(conversation.agent_key);
    if (!group) {
      group = {
        key: conversation.agent_key,
        name: agentByKey.get(conversation.agent_key)?.name || conversation.agent_key,
        conversations: [],
        runningCount: 0,
      };
      groups.set(conversation.agent_key, group);
    }
    group.conversations.push(conversation);
    if (conversation.running) group.runningCount++;
  }
  return [...groups.values()];
}

// LiveBadge is the small pulsing "live" chip reused from the task's main-agent
// console — shown while a turn is streaming.
function LiveBadge() {
  return (
    <span className="inline-flex items-center gap-1 rounded bg-blue-500/15 px-1.5 py-0.5 text-[10px] font-medium text-blue-600 dark:text-blue-400">
      <span className="size-1 animate-pulse rounded-full bg-blue-500" />
      {t("Live")}
    </span>
  );
}

// Composer is the shared bottom input (textarea grows to a cap, Enter sends,
// Shift+Enter newlines) — the same affordance across DraftChat and ChatView.
function Composer({
  value,
  onChange,
  onSend,
  disabled,
  placeholder,
  leftSlot,
  running,
  onStop,
  stopDisabled,
  attachments,
  onPickFiles,
  onRemoveAttachment,
  uploading,
  allowBtw,
}: {
  value: string;
  onChange: (v: string) => void;
  onSend: () => void;
  disabled: boolean;
  placeholder: string;
  leftSlot?: React.ReactNode;
  running?: boolean;
  onStop?: () => void;
  stopDisabled?: boolean;
  // Upload method 1: the paperclip button + attachment chip preview only appear when onPickFiles is provided.
  attachments?: ChatAttachment[];
  onPickFiles?: (files: File[]) => void;
  onRemoveAttachment?: (path: string) => void;
  uploading?: boolean;
  allowBtw?: boolean;
}) {
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const atts = attachments ?? [];
  // The send key binding comes from system settings (localStorage); Enter sends by default.
  const sendMode = useChatSendMode();
  function onKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (!shouldSubmitOnKey(e, sendMode)) return;
    e.preventDefault();
    onSend();
  }
  return (
    <div className="border-t p-3">
      {atts.length > 0 && (
        <div className="mb-2 flex flex-wrap gap-1.5">
          {atts.map((a) => (
            <div
              key={a.path}
              className="flex items-center gap-1.5 rounded-md border bg-muted/50 px-2 py-1 text-xs"
              title={a.path}
            >
              <PaperclipIcon className="size-3 shrink-0 text-primary" />
              <span className="max-w-[160px] truncate">{a.name}</span>
              <span className="text-muted-foreground">{formatBytes(a.size)}</span>
              {onRemoveAttachment && (
                <button
                  type="button"
                  className="ms-0.5 text-muted-foreground hover:text-foreground"
                  onClick={() => onRemoveAttachment(a.path)}
                  aria-label={t("Remove")}
                  title={t("Remove")}
                >
                  <XIcon className="size-3" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-start gap-2">
        {leftSlot ? <div className="mt-1 w-full sm:w-auto">{leftSlot}</div> : null}
        {onPickFiles && (
          <>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                // A FileList is live-bound to the input element: snapshot it into an array first, then clear value,
                // otherwise the async onPickFiles (which may need to create a conversation first in draft mode) resumes with an empty list.
                const picked = Array.from(e.target.files ?? []);
                e.target.value = ""; // allow re-picking the same file
                if (picked.length > 0) onPickFiles(picked);
              }}
            />
            <Button
              className="mt-1"
              size="icon"
              variant="ghost"
              onClick={() => fileInputRef.current?.click()}
              disabled={disabled || uploading}
              aria-label={t("Upload files")}
              title={t("Upload files")}
            >
              {uploading ? <Loader2Icon className="size-4 animate-spin" /> : <PaperclipIcon className="size-4" />}
            </Button>
          </>
        )}
        <MentionTextarea
          aria-label={t("Type a message, @ to reference records, Enter to send")}
          className="max-h-40 min-h-10 min-w-0 flex-1 resize-none"
          rows={1}
          placeholder={placeholder}
          value={value}
          disabled={disabled && !(running && allowBtw)}
          onValueChange={onChange}
          onKeyDown={onKeyDown}
        />
        {running && allowBtw && isBtwCommand(value) && (
          <Button
            className="mt-1"
            size="icon"
            onClick={onSend}
            aria-label={t("Send side question")}
            title={t("Send side question")}
          >
            <ArrowUpIcon />
          </Button>
        )}
        {running ? (
          // while a run is in flight the send button becomes a stop button —
          // aborts just this session (the trigger queue keeps going).
          <Button
            className="mt-1"
            size="icon"
            variant="destructive"
            onClick={onStop}
            disabled={stopDisabled}
            aria-label={t("Stop this run")}
            title={t("Stop this run")}
          >
            <Square className="size-3.5 fill-current" />
          </Button>
        ) : (
          <Button
            className="mt-1"
            size="icon"
            onClick={onSend}
            disabled={disabled || (!value.trim() && atts.length === 0)}
            title={t("Send message")}
            aria-label={t("Send message")}
          >
            <ArrowUpIcon />
          </Button>
        )}
      </div>
    </div>
  );
}

// LLMProfileRow shows the active LLM config below the composer and lets a person
// switch it via a Popover. `selected` is the profile id or null for default.
function LLMProfileRow({
  profiles,
  selected,
  onChange,
  disabled,
  rightSlot,
}: {
  profiles: LLMProfile[];
  selected: number | null;
  onChange: (id: number | null) => void;
  disabled?: boolean;
  rightSlot?: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  const admin = isAdmin(useCurrentUser().role);
  if (!admin) return rightSlot && <div className="flex shrink-0 items-center px-1 pt-0.5 pb-1">{rightSlot}</div>;
  const activeDefault = profiles.find((p) => p.is_default);
  const current = selected != null ? profiles.find((p) => Number(p.id) === selected) : null;
  const label = current
    ? current.name
    : activeDefault
      ? t("Default ({name})", { name: activeDefault.name })
      : t("Default");

  return (
    <div className="flex min-w-0 shrink-0 items-center gap-1 px-1 pt-0.5 pb-1">
      <ZapIcon className="text-muted-foreground/50 size-3 shrink-0" />
      <span className="truncate text-muted-foreground/70 text-xs" title={label}>
        {label}
      </span>
      <Popover open={open} onOpenChange={disabled ? undefined : setOpen}>
        <PopoverTrigger asChild>
          <button
            type="button"
            disabled={disabled}
            className="flex shrink-0 items-center gap-0.5 text-primary text-xs hover:underline disabled:pointer-events-none disabled:opacity-40"
          >
            {t("Change")}
            <ChevronDownIcon className="size-3" />
          </button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-64 p-1">
          <p className="text-muted-foreground px-2 py-1 text-[11px] font-medium">{t("Select an LLM profile")}</p>
          {/* default option */}
          <button
            type="button"
            onClick={() => {
              onChange(null);
              setOpen(false);
            }}
            className={cn(
              "flex w-full flex-col rounded px-2 py-1.5 text-start hover:bg-accent",
              selected == null && "bg-accent",
            )}
          >
            <span className="text-sm">
              {activeDefault ? t("Default ({name})", { name: activeDefault.name }) : t("Default")}
            </span>
            {activeDefault && (
              <span className="text-muted-foreground text-[11px]">
                {activeDefault.format} · {activeDefault.model}
              </span>
            )}
          </button>
          {profiles.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                onChange(Number(p.id));
                setOpen(false);
              }}
              className={cn(
                "flex w-full flex-col rounded px-2 py-1.5 text-start hover:bg-accent",
                selected === Number(p.id) && "bg-accent",
              )}
            >
              <span className="text-sm">{p.name}</span>
              <span className="text-muted-foreground text-[11px]">
                {p.format} · {p.model}
              </span>
            </button>
          ))}
        </PopoverContent>
      </Popover>
      {rightSlot}
    </div>
  );
}

// DraftChat is the default right-pane view: a fresh chat (agent picker in the
// header, centered empty state, composer) with NO conversation created yet. The
// conversation is created lazily on the first send (ChatGPT-style), then the
// parent switches to the real ChatView.
function DraftChat({
  agents,
  profiles,
  defaultAgentKey = null,
  onStarted,
}: {
  agents: Agent[];
  profiles: LLMProfile[];
  defaultAgentKey?: string | null;
  onStarted: (c: Conversation, pending?: { input?: string; attachments?: ChatAttachment[] }, select?: boolean) => void;
}) {
  const [state, dispatch] = React.useReducer(draftChatReducer, null, () => ({
    ...initialDraftChatState,
    form: { ...initialDraftChatState.form, agentKey: resolveDraftAgentKey("", agents, defaultAgentKey, true) },
  }));
  const { agentKey, llmProfileId, input } = state.form;
  const sending = state.requests.send.pending;
  const uploading = state.requests.upload.pending;
  const prevDefaultAgentKey = React.useRef<string | null>(defaultAgentKey);
  // False once the user has left this draft while a request was still pending.
  const mounted = React.useRef(true);
  React.useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // Default to the active agent filter (falling back to Auto) on load and
  // whenever the sidebar agent filter changes.
  React.useEffect(() => {
    const filterChanged = prevDefaultAgentKey.current !== defaultAgentKey;
    prevDefaultAgentKey.current = defaultAgentKey;
    dispatch({ type: "agentDefaultsChanged", agents, defaultAgentKey, filterChanged });
  }, [agents, defaultAgentKey]);

  const agent = agents.find((a) => a.key === agentKey);

  async function send() {
    const msg = input.trim();
    if (!msg || !agentKey || sending) return;
    dispatch({ type: "request/started", key: "send" });
    let created: Conversation | undefined;
    try {
      created = await api.createConversation(agentKey, "", llmProfileId);
      await api.sendConversationMessage(created.id, msg);
      onStarted(created);
    } catch (e) {
      toast.error(t("Send failed: {error}", { error: (e as Error).message }));
      dispatch({ type: "request/finished", key: "send" });
      // The conversation already exists: keep the text in it, and open it unless the user has moved on.
      if (created) onStarted(created, { input: msg }, mounted.current);
    }
  }

  // Attachments need a conversation to own the uploads dir (sessions/conv-<id>/),
  // and a draft has none yet — so picking a file CREATES the conversation, uploads
  // into it, then hands off to ChatView carrying the typed text + attachments (the
  // user sends from there). Mirrors the task main-agent console's upload, adapted to
  // the ChatGPT-style lazy-create flow.
  async function pickFiles(files: File[]) {
    if (files.length === 0 || !agentKey || uploading || sending) return;
    dispatch({ type: "request/started", key: "upload" });
    let created: Conversation | undefined;
    try {
      created = await api.createConversation(agentKey, "", llmProfileId);
      const r = await api.chatUpload("session", `conv-${created.id}`, files);
      onStarted(created, { input, attachments: r.attachments });
    } catch (e) {
      toast.error(t("Upload failed: {error}", { error: (e as Error).message }));
      dispatch({ type: "request/finished", key: "upload" });
      if (created) onStarted(created, { input }, mounted.current);
    }
  }

  const agentPicker = (
    <Select value={agentKey} onValueChange={(key) => dispatch({ type: "agentChanged", agentKey: key })}>
      <SelectTrigger className="w-full sm:w-40" aria-label={t("Select an agent…")}>
        <SelectValue placeholder={t("Select an agent…")} />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          {agents.map((a) => (
            <SelectItem key={a.key} value={a.key}>
              <span className="flex items-center gap-2">
                <Bot className="size-3.5" />
                {a.name}
                {!a.builtin && (
                  <Badge variant="outline" className="px-1 py-0 text-[9px]">
                    {t("Custom")}
                  </Badge>
                )}
              </span>
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );

  return (
    <>
      {/* empty / landing state fills the panel */}
      <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-4 text-center">
        <div className="bg-primary/10 flex size-12 items-center justify-center rounded-full">
          <Bot className="text-primary size-6" />
        </div>
        <div className="text-sm font-medium">
          {t('Start a conversation with "{name}"', { name: agent?.name ?? t("Agent") })}
        </div>
        {agent?.description && <p className="text-muted-foreground max-w-md text-xs">{agent.description}</p>}
      </div>

      <Composer
        value={input}
        onChange={(value) => dispatch({ type: "inputChanged", input: value })}
        onSend={send}
        disabled={sending || uploading || !agentKey}
        placeholder={t("Type a message, @ to reference records, Enter to send")}
        leftSlot={agentPicker}
        onPickFiles={pickFiles}
        uploading={uploading}
      />
      <LLMProfileRow
        profiles={profiles}
        selected={llmProfileId}
        onChange={(id) => dispatch({ type: "llmProfileChanged", llmProfileId: id })}
        disabled={sending || uploading}
      />
    </>
  );
}

// ChatView is the right pane for one conversation — mirrors the task detail's
// main-agent console: header with agent + live badge + token/duration meta, a
// scroll-stick transcript (chat mode), and the composer.
function ChatView({
  conv,
  agents,
  profiles,
  initial,
  onDraftChanged,
  onSendFailed,
  onAttachmentsUploaded,
  onTitleMaybeChanged,
  onConvUpdated,
}: {
  conv: Conversation;
  agents: Agent[];
  profiles: LLMProfile[];
  // Unsent text + already-uploaded attachments to start from (read once, on mount).
  initial?: ComposerDraft;
  onDraftChanged: (id: number, draft: ComposerDraft) => void;
  onSendFailed: (id: number, draft: ComposerDraft) => void;
  onAttachmentsUploaded: (id: number, attachments: ChatAttachment[]) => void;
  onTitleMaybeChanged: () => void;
  onConvUpdated: () => void;
}) {
  const approvalFocus: ReturnType<typeof useApprovalFocus> = useApprovalFocus({ conversationId: conv.id });
  // Upload method 1: already-uploaded attachments (stored under sessions/conv-<id>/uploads/) are sent with the next message.
  const [state, dispatch] = React.useReducer(chatViewReducer, initial, initChatViewState);
  const { messages, running, initialHistory, hasMore } = state.transcript;
  const { input, attachments } = state.composer;
  // Keep the page's draft in step, so reopening restores only what is still unsent.
  React.useEffect(() => {
    onDraftChanged(conv.id, { input, attachments });
  }, [conv.id, input, attachments, onDraftChanged]);
  const sending = state.requests.send.pending;
  const stopping = state.requests.stop.pending;
  const uploading = state.requests.upload.pending;
  const cursorRef = React.useRef(0); // newest loaded id — incremental-tail anchor
  const earliestRef = React.useRef(0); // earliest loaded id — reverse-pagination anchor
  const hasMoreRef = React.useRef(false); // older history remains above the loaded window
  const loadingMoreRef = React.useRef(false); // guard: one scroll-up load at a time
  const agent = agents.find((a) => a.key === conv.agent_key);
  const currentProfileId = conv.llm_profile_id ?? null;
  const turboOn = conv.turbo ?? true;
  const [turboBusy, setTurboBusy] = React.useState(false);
  const side = useSideQuestions(`/api/conversations/${conv.id}`);
  const answeredModel = useAnsweredModel(`conv-${conv.id}`);

  async function toggleTurbo(next: boolean) {
    if (turboBusy) return;
    setTurboBusy(true);
    try {
      await api.setConversationTurbo(conv.id, next);
      onConvUpdated();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setTurboBusy(false);
    }
  }

  async function changeProfile(id: number | null) {
    try {
      await api.updateConversationProfile(conv.id, id);
      onConvUpdated();
    } catch (e) {
      toast.error(t("Failed to switch LLM: {error}", { error: (e as Error).message }));
    }
  }

  // conversation-scoped detail fetcher for the reused Transcript renderer.
  const fetchDetail = React.useCallback((seq: number) => api.conversationMsgDetail(conv.id, seq), [conv.id]);

  // seq of the most-recent TodoWrite tool call (for the Todo popover); null if none.
  const latestTodoSeq = React.useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i--) {
      const a = messages[i];
      if (a.kind === "tool_use" && a.tool === "TodoWrite") return a.seq;
    }
    return null;
  }, [messages]);

  // reset + load whenever the selected conversation changes. Load only the LATEST
  // page on open — a long thread's final answer sits at the very end, so the newest
  // page shows it immediately (issue #3: opening/refresh used to load the oldest
  // page, so the completed result was missing until another message advanced the
  // cursor). Older history streams in on scroll-up (loadEarlier below).
  React.useEffect(() => {
    cursorRef.current = 0;
    earliestRef.current = 0;
    hasMoreRef.current = false;
    dispatch({ type: "conversationReset" });
    let live = true;
    api
      .conversationHistory(conv.id, 0, HISTORY_PAGE)
      .then((r) => {
        if (!live) return;
        dispatch({ type: "latestHistoryLoaded", items: r.items, hasMore: r.hasMore, running: r.running });
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        earliestRef.current = r.items.length ? r.items[0].seq : 0;
        hasMoreRef.current = r.hasMore;
      })
      .catch(() => {
        // A source link can retry history through its locator; ordinary chats
        // retain the existing usable empty state on a transient failure.
        if (live) dispatch({ type: "latestHistoryFailed" });
      });
    return () => {
      live = false;
    };
  }, [conv.id]);

  // A trigger or another tab may start a turn while this conversation is open.
  // A false list snapshot must not stop the tail before its final messages load.
  React.useEffect(() => {
    if (conv.running) dispatch({ type: "transcriptChanged", patch: { running: true } });
  }, [conv.running]);

  // Wait for the initial history cursor before draining the tail. Starting at
  // zero on open would replay the entire thread alongside the latest page.
  React.useEffect(() => {
    if (!running || initialHistory === "pending") return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      let delay: number | null = 1000;
      try {
        const since = cursorRef.current;
        const r = await api.conversationMessages(conv.id, since);
        if (!live) return;
        delay = conversationPollDelay(since, r, initialHistory);
        dispatch({ type: "messagesPolled", items: r.items, running: delay !== null });
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        if (delay === null) onTitleMaybeChanged(); // first-turn auto-title landed
      } catch {
        /* transient — keep polling */
      } finally {
        // Slow responses must not overlap another poll with the same cursor.
        if (live && delay !== null) timer = setTimeout(() => void tick(), delay);
      }
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [running, initialHistory, conv.id, onTitleMaybeChanged]);

  const loadFocusPage = React.useCallback(
    (before: number) => api.conversationHistory(conv.id, before, HISTORY_PAGE),
    [conv.id],
  );
  const mergeFocusPage = React.useCallback((page: { items: Activity[]; hasMore: boolean }) => {
    dispatch({ type: "olderHistoryMerged", items: page.items, hasMore: page.hasMore });
    earliestRef.current = page.items[0]?.seq ?? earliestRef.current;
    hasMoreRef.current = page.hasMore;
  }, []);
  const focusHistory: ReturnType<typeof useApprovalHistory> = useApprovalHistory(
    approvalFocus.state?.source,
    initialHistory !== "pending",
    messages,
    loadFocusPage,
    mergeFocusPage,
  );

  // ---- transcript auto-scroll (open → bottom; stick to bottom unless scrolled up) ----
  const contentRef = React.useRef<HTMLDivElement | null>(null);
  const viewport = React.useCallback(
    () => (contentRef.current?.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null) ?? null,
    [],
  );
  // Scroll-up loads one older page and preserves the visible row unless the reader jumps to the end.
  const loadEarlier = React.useCallback(
    async (restoreAfterPrepend: () => void) => {
      if (loadingMoreRef.current || !hasMoreRef.current) return;
      loadingMoreRef.current = true;
      try {
        const r = await api.conversationHistory(conv.id, earliestRef.current, HISTORY_PAGE);
        dispatch({ type: "olderHistoryMerged", items: r.items, hasMore: r.hasMore });
        if (r.items.length) earliestRef.current = r.items[0].seq;
        hasMoreRef.current = r.hasMore;
        requestAnimationFrame(restoreAfterPrepend);
      } catch {
        /* transient — a later scroll retries */
      } finally {
        loadingMoreRef.current = false;
      }
    },
    [conv.id],
  );
  const ignoreTranscriptScroll = React.useCallback(
    () => Boolean(approvalFocus.state && !focusHistory.ready),
    [approvalFocus.state, focusHistory.ready],
  );
  const handleTranscriptScroll = React.useCallback(
    (vp: HTMLElement, restoreAfterPrepend: () => void) => {
      if (approvalFocus.state && !focusHistory.ready) return;
      if (vp.scrollTop <= 80) void loadEarlier(restoreAfterPrepend); // near top → pull an older page
    },
    [approvalFocus.state, focusHistory.ready, loadEarlier],
  );
  const { showScrollToBottom, scrollToBottom, resetToBottom, syncBottom } = useStickyBottomScroll({
    getViewport: viewport,
    contentRef,
    rebindKey: conv.id,
    suppressAutoScroll: Boolean(approvalFocus.state),
    ignoreScroll: ignoreTranscriptScroll,
    onScroll: handleTranscriptScroll,
  });
  // open/switch a conversation → jump to the latest (bottom)
  // biome-ignore lint/correctness/useExhaustiveDependencies: changing conversations intentionally retriggers the scroll reset.
  React.useLayoutEffect(() => {
    resetToBottom();
  }, [conv.id, resetToBottom]);
  // new activity → stick to bottom only if the user is already pinned there
  // biome-ignore lint/correctness/useExhaustiveDependencies: message and running changes intentionally retrigger bottom anchoring.
  React.useLayoutEffect(() => {
    syncBottom();
  }, [messages, running, syncBottom]);

  // Per-conversation token total, live — same accounting as the main-agent
  // console: completed runs' `result` sum + the in-progress run's latest `usage`.
  const tokenTotal = React.useMemo(() => {
    let i = 0,
      o = 0,
      cr = 0;
    let li = 0,
      lo = 0,
      lcr = 0;
    let turns = 0; // agent loop turns = model call count (one kind='usage' entry each)
    for (const a of messages) {
      if (a.kind === "result") {
        i += a.input_tokens ?? 0;
        o += a.output_tokens ?? 0;
        cr += a.cache_read_tokens ?? 0;
        li = lo = lcr = 0;
      } else if (a.kind === "usage") {
        turns += 1;
        li = a.input_tokens ?? 0;
        lo = a.output_tokens ?? 0;
        lcr = a.cache_read_tokens ?? 0;
      }
    }
    const I = i + li,
      O = o + lo,
      CR = cr + lcr;
    return { i: I, o: O, cr: CR, turns, any: I + O + CR > 0 };
  }, [messages]);

  // pickFiles uploads into this conversation's session dir (sessions/conv-<id>/
  // uploads/) and queues the returned metadata to send with the next message.
  async function pickFiles(files: File[]) {
    if (files.length === 0) return;
    dispatch({ type: "request/started", key: "upload" });
    try {
      const r = await api.chatUpload("session", `conv-${conv.id}`, files);
      dispatch({ type: "attachmentsUploaded", attachments: r.attachments });
      // also in the page's draft, in case this conversation was left meanwhile
      onAttachmentsUploaded(conv.id, r.attachments);
    } catch (e) {
      toast.error(t("Upload failed: {error}", { error: (e as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "upload" });
    }
  }

  async function send() {
    const msg = input.trim();
    const atts = attachments;
    if (side.handleCommand(msg, () => dispatch({ type: "composerChanged", patch: { input: "" } }))) return;
    if ((!msg && atts.length === 0) || sending || running) return;
    dispatch({ type: "messageSendStarted" });
    try {
      await api.sendConversationMessage(conv.id, msg, atts.length ? atts : undefined);
      // The live loop pulls the persisted human turn immediately. Sharing that
      // fetch avoids racing a separate post-send request against the poller.
      dispatch({ type: "transcriptChanged", patch: { running: true } });
    } catch (e) {
      toast.error(t("Send failed: {error}", { error: (e as Error).message }));
      // restore so the user doesn't lose their text and attachments, here and in
      // the page's draft in case this conversation was left meanwhile
      dispatch({ type: "messageSendFailed", input: msg, attachments: atts });
      onSendFailed(conv.id, { input: msg, attachments: atts });
    } finally {
      dispatch({ type: "request/finished", key: "send" });
    }
  }

  // stop aborts the in-flight run for this conversation. running flips to false on
  // the next 1s poll once the backend unwinds the agent; the trigger queue is not
  // affected — the agent's next queued fire still starts.
  async function stop() {
    if (stopping) return;
    dispatch({ type: "request/started", key: "stop" });
    try {
      await api.stopConversation(conv.id);
    } catch (e) {
      toast.error(t("Stop failed: {error}", { error: (e as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "stop" });
    }
  }

  return (
    <SideQuestionWorkspace side={side} label={agent?.name ?? conv.agent_key} composerLayout="inline">
      {/* header: which agent + live + token meta */}
      <div className="flex min-w-0 flex-wrap items-center gap-2 border-b px-4 py-2.5">
        <Bot className="text-muted-foreground size-4 shrink-0" />
        <span className="min-w-0 max-w-48 truncate text-sm font-medium">{agent?.name ?? conv.agent_key}</span>
        <span className="text-muted-foreground hidden shrink-0 font-mono text-xs sm:inline">{conv.agent_key}</span>
        {agent && !agent.builtin && (
          <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px]">
            {t("Custom")}
          </Badge>
        )}
        {agent?.description && (
          <span className="text-muted-foreground min-w-0 truncate text-xs">{agent.description}</span>
        )}
        {answeredModel && (
          <Badge
            variant="outline"
            className="max-w-52 shrink-0 font-mono font-normal"
            title={t("Answered by {model}", { model: answeredModel })}
          >
            <span className="truncate">{answeredModel}</span>
          </Badge>
        )}
        {running && <LiveBadge />}
        <SideQuestionButton side={side} />
        <label
          htmlFor={`conv-turbo-${conv.id}`}
          title={t("Turbo mode (accept approvals automatically)")}
          className={cn(
            "flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs transition-colors",
            turboOn
              ? "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400"
              : "text-muted-foreground",
          )}
        >
          <ZapIcon className="size-3 shrink-0" />
          <span>{t("Turbo")}</span>
          <Switch
            id={`conv-turbo-${conv.id}`}
            aria-label={t("Turbo mode (accept approvals automatically)")}
            checked={turboOn}
            disabled={turboBusy}
            onCheckedChange={(checked) => void toggleTurbo(checked)}
            className="scale-75"
          />
        </label>
        <div className="text-muted-foreground ms-auto flex min-w-0 max-w-full items-center justify-end gap-x-3 gap-y-1 text-xs max-sm:w-full max-sm:flex-wrap">
          {tokenTotal.turns > 0 && (
            <span title={t("Agent loop turns (model calls)")} className="tabular-nums">
              {t("{count} turns", { count: tokenTotal.turns })}
            </span>
          )}
          {tokenTotal.any && (
            <span title={t("input / cache(read) / output tokens")} className="min-w-0 truncate tabular-nums">
              {t("input {input} · cache {cache} · output {output}", {
                input: formatTokens(tokenTotal.i),
                cache: formatTokens(tokenTotal.cr),
                output: formatTokens(tokenTotal.o),
              })}
            </span>
          )}
        </div>
      </div>

      <ApprovalExecutionFocus focus={approvalFocus} history={focusHistory} />

      {/* messages */}
      <div className="relative flex min-h-0 min-w-0 flex-1 flex-col">
        <ScrollArea type="auto" className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
          <div className="min-w-0 max-w-full px-4 py-3" ref={contentRef}>
            {messages.length === 0 && !running ? (
              <div className="text-muted-foreground py-10 text-center text-sm">
                {t('Start a conversation with "{name}"', { name: agent?.name ?? conv.agent_key })}
              </div>
            ) : (
              <>
                {hasMore && (
                  <div className="text-muted-foreground/70 pb-2 text-center text-[11px]">
                    {t("Scroll up to load earlier messages…")}
                  </div>
                )}
                <Transcript
                  activity={messages}
                  live={running}
                  chat
                  fetchDetail={fetchDetail}
                  focusedSeq={focusHistory.ready ? approvalFocus.state?.source?.seq : undefined}
                />
              </>
            )}
          </div>
        </ScrollArea>
        <ScrollToBottomButton visible={showScrollToBottom} onClick={scrollToBottom} />
      </div>

      <Composer
        value={input}
        onChange={(value) => dispatch({ type: "composerChanged", patch: { input: value } })}
        onSend={send}
        disabled={running || sending}
        allowBtw
        placeholder={
          running
            ? t("Agent is replying; type /btw to ask a side question…")
            : t("Type a message, @ to reference records, Enter to send")
        }
        running={running}
        onStop={stop}
        stopDisabled={stopping}
        attachments={attachments}
        onPickFiles={pickFiles}
        onRemoveAttachment={(path) => dispatch({ type: "attachmentRemoved", path })}
        uploading={uploading}
      />
      <LLMProfileRow
        profiles={profiles}
        selected={currentProfileId}
        onChange={changeProfile}
        disabled={running || sending}
        rightSlot={<TodoPopover seq={latestTodoSeq} fetchDetail={fetchDetail} />}
      />
    </SideQuestionWorkspace>
  );
}

// ConversationItem is one row in the left rail: title, agent subtitle, inline
// rename, pin marker, and a compact action menu. Rows nested under an agent
// group drop the agent subtitle (showAgent=false) — the header already says it.
const ConversationItem = React.memo(function ConversationItem({
  conv,
  agent,
  showAgent = true,
  active,
  renaming,
  renameText,
  onSelect,
  onStartRename,
  onRenameText,
  onCommitRename,
  onCancelRename,
  onTogglePinned,
  onDelete,
  selectionMode,
  selectedForDelete,
  onSelectedForDeleteChange,
}: {
  conv: Conversation;
  agent?: Agent;
  showAgent?: boolean;
  active: boolean;
  renaming: boolean;
  renameText: string;
  onSelect: (id: number) => void;
  onStartRename: (conversation: Conversation) => void;
  onRenameText: (v: string) => void;
  onCommitRename: (id: number, title: string) => void;
  onCancelRename: () => void;
  onTogglePinned: (conversation: Conversation) => void;
  onDelete: (id: number) => void;
  selectionMode: boolean;
  selectedForDelete: boolean;
  onSelectedForDeleteChange: (id: number, checked: boolean) => void;
}) {
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const renameInputRef = React.useRef<HTMLInputElement>(null);
  const cancelRenameRef = React.useRef(false);
  const pinned = conversationIsPinned(conv);

  React.useEffect(() => {
    if (!renaming) return;
    cancelRenameRef.current = false;
    renameInputRef.current?.focus();
    renameInputRef.current?.select();
  }, [renaming]);

  return (
    <div
      className={cn(
        "group flex min-w-0 items-center gap-1 rounded-md pe-1 transition-colors",
        active ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
      )}
    >
      {selectionMode && (
        <Checkbox
          checked={selectedForDelete}
          onCheckedChange={(checked) => onSelectedForDeleteChange(conv.id, checked === true)}
          aria-label={t('Select conversation "{title}"', { title: conv.title || t("New conversation") })}
          className="ms-1 shrink-0"
        />
      )}
      {renaming ? (
        <input
          ref={renameInputRef}
          value={renameText}
          onChange={(e) => onRenameText(e.target.value)}
          onBlur={() => {
            if (!cancelRenameRef.current) onCommitRename(conv.id, renameText);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") onCommitRename(conv.id, renameText);
            if (e.key === "Escape") {
              e.preventDefault();
              cancelRenameRef.current = true;
              onCancelRename();
            }
          }}
          className="border-input bg-background min-w-0 flex-1 rounded-md border px-2 py-1 text-sm"
        />
      ) : (
        <button
          type="button"
          onClick={() => onSelect(conv.id)}
          onDoubleClick={() => onStartRename(conv)}
          title={t("Double-click to rename")}
          className="min-w-0 flex-1 rounded-md px-2 py-1.5 text-start"
        >
          <div className="flex min-w-0 items-center gap-1.5">
            {pinned && <PinIcon className="text-primary size-3 shrink-0" aria-label={t("Pinned")} />}
            <div className="truncate text-sm">{conv.title || t("New conversation")}</div>
            {conv.running ? (
              <Badge variant="secondary" className="shrink-0 gap-1" title={t("Agent is running")}>
                <Spinner className="size-3" aria-hidden="true" />
                {t("Running")}
              </Badge>
            ) : null}
          </div>
          <div className="text-muted-foreground flex min-w-0 items-center gap-1 text-[11px]">
            {showAgent && (
              <>
                <Bot className="size-3 shrink-0" />
                <span className="min-w-0 truncate">{agent?.name ?? conv.agent_key}</span>
                <span className="shrink-0">·</span>
              </>
            )}
            <span className="shrink-0">
              {new Date(conv.created_at).toLocaleDateString(intlLocale, {
                month: "numeric",
                day: "numeric",
                hour: "2-digit",
                minute: "2-digit",
              })}
            </span>
            <span className="shrink-0 opacity-60">#{conv.id}</span>
          </div>
        </button>
      )}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            size="icon-sm"
            className="text-muted-foreground shrink-0"
            aria-label={t('Manage conversation "{title}"', { title: conv.title || t("New conversation") })}
          >
            <MoreHorizontalIcon />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuGroup>
            <DropdownMenuItem onSelect={() => onStartRename(conv)}>
              <PencilIcon />
              {t("Rename")}
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => onTogglePinned(conv)}>
              {pinned ? <PinOffIcon /> : <PinIcon />}
              {pinned ? t("Unpin") : t("Pin")}
            </DropdownMenuItem>
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          <DropdownMenuGroup>
            <DropdownMenuItem variant="destructive" onSelect={() => setDeleteOpen(true)}>
              <Trash2Icon />
              {t("Delete")}
            </DropdownMenuItem>
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('Delete conversation "{title}"?', { title: conv.title || t("New conversation") })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t("This action cannot be undone.")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => onDelete(conv.id)}>{t("Delete")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
});

// AgentGroupHeader is the sticky, clickable divider above one agent's rows:
// collapse chevron, agent name, a running marker, and the row count.
function AgentGroupHeader({
  group,
  collapsed,
  hasActive,
  onToggle,
}: {
  group: AgentGroup;
  collapsed: boolean;
  hasActive: boolean;
  onToggle: (key: string) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onToggle(group.key)}
      aria-expanded={!collapsed}
      title={collapsed ? t('Expand "{name}"', { name: group.name }) : t('Collapse "{name}"', { name: group.name })}
      className={cn(
        "sticky top-0 z-10 flex min-w-0 items-center gap-1.5 rounded-md bg-card px-1.5 py-1 text-start font-medium text-[11px] transition-colors hover:bg-accent/50",
        collapsed && hasActive ? "text-foreground" : "text-muted-foreground",
      )}
    >
      <ChevronRightIcon className={cn("size-3 shrink-0 transition-transform", !collapsed && "rotate-90")} />
      <Bot className="size-3 shrink-0" />
      <span className="min-w-0 flex-1 truncate">{group.name}</span>
      {collapsed && hasActive && (
        <span
          className="size-1.5 shrink-0 rounded-full bg-primary"
          title={t("The current conversation is in this group")}
        />
      )}
      {group.runningCount > 0 && (
        <Spinner
          className="size-3 shrink-0"
          aria-label={t("{count} conversations running", { count: group.runningCount })}
        />
      )}
      <span className="shrink-0 tabular-nums opacity-60">{group.conversations.length}</span>
    </button>
  );
}

export default function ChatPage() {
  const [state, dispatch] = React.useReducer(chatPageReducer, undefined, initChatPageState);
  const { agents, profiles } = state.catalog;
  const { items: convs, loaded: convsLoaded } = state.list;
  const [conversationID] = useQueryState("c", "");
  const selectedId = /^[1-9]\d*$/.test(conversationID) ? Number(conversationID) : null;
  const setSelectedId = React.useCallback((next: React.SetStateAction<number | null>) => {
    const raw = new URLSearchParams(window.location.search).get("c");
    const current = raw && /^[1-9]\d*$/.test(raw) ? Number(raw) : null;
    const id = typeof next === "function" ? next(current) : next;
    if (id !== current) updateQuery({ c: id === null ? "" : String(id), approval: null });
  }, []);
  const [approvalID] = useQueryState("approval", "");
  const sourceRequested = Boolean(approvalID);
  const { agentFilter, visibleCount: visibleConversationCount, collapsedAgents } = state.sidebar;
  const { id: renamingId, text: renameText } = state.rename;
  // selectionMode gates the multi-select UI: off by default (clean list, no
  // checkboxes); the header "Select" button turns it on, "Done" turns it off and
  // clears the selection.
  const { selectionMode, selection: selectedConversationIds, bulkDeleteOpen, draftByConv } = state;
  const bulkDeleting = state.requests.bulkDelete.pending;
  const selectConversation = React.useCallback(
    (id: number | null) => {
      setSelectedId(id);
    },
    [setSelectedId],
  );

  const saveDraft = React.useCallback((id: number, draft: ComposerDraft) => {
    dispatch({ type: "draftChanged", id, draft });
  }, []);

  const keepRejectedDraft = React.useCallback((id: number, draft: ComposerDraft) => {
    dispatch({ type: "sendFailed", id, draft });
  }, []);

  const keepUploadedAttachments = React.useCallback((id: number, attachments: ChatAttachment[]) => {
    dispatch({ type: "attachmentsUploaded", id, attachments });
  }, []);

  const conversationListSeq = React.useRef(0);
  const reloadConvs = React.useCallback(async () => {
    const seq = ++conversationListSeq.current;
    try {
      const items = await api.conversations();
      if (seq === conversationListSeq.current) {
        dispatch({ type: "list/loaded", items });
        dispatch({ type: "list/loadFinished" });
      }
    } catch {
      // Preserve the selected transcript and list on a transient poll failure.
    }
  }, []);
  React.useEffect(() => {
    api
      .agents()
      .then((items) => dispatch({ type: "catalogChanged", patch: { agents: items } }))
      .catch(() => {
        /* Agent metadata is optional for rendering an existing conversation. */
      });
  }, []);
  // Once the role is known.
  const admin = isAdmin(useCurrentUser().role);
  React.useEffect(() => {
    if (!admin) return;
    api
      .llmProfiles()
      .then((items) => dispatch({ type: "catalogChanged", patch: { profiles: items } }))
      .catch(() => {
        /* The conversation remains usable without profile labels. */
      });
  }, [admin]);

  // One list poll supplies runtime state for all sidebar rows, including the
  // unselected ones. Await completion so slow requests do not overlap.
  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      await reloadConvs();
      if (!disposed) timer = setTimeout(() => void poll(), 2000);
    }
    void poll();
    return () => {
      disposed = true;
      conversationListSeq.current++;
      clearTimeout(timer);
    };
  }, [reloadConvs]);

  React.useEffect(() => {
    dispatch({ type: "selection/pruned", keep: convs.map((conversation) => conversation.id) });
  }, [convs]);

  React.useEffect(() => {
    const raw = getLocalStorageValue(COLLAPSED_AGENTS_KEY);
    if (!raw) return;
    try {
      const keys = JSON.parse(raw);
      if (Array.isArray(keys))
        dispatch({
          type: "collapsedAgentsRestored",
          keys: keys.filter((key): key is string => typeof key === "string"),
        });
    } catch {
      // Corrupted entry → start with everything expanded.
    }
  }, []);

  // Persist only after the user toggles a group, so hydration never writes back.
  const collapsedAgentsTouched = React.useRef(false);
  const toggleAgentCollapsed = React.useCallback((key: string) => {
    collapsedAgentsTouched.current = true;
    dispatch({ type: "agentGroupToggled", key });
  }, []);
  React.useEffect(() => {
    if (collapsedAgentsTouched.current) {
      setLocalStorageValue(COLLAPSED_AGENTS_KEY, JSON.stringify([...collapsedAgents]));
    }
  }, [collapsedAgents]);

  React.useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (!params.has("c")) {
      const saved = getLocalStorageValue(LAST_CONVERSATION_KEY);
      updateQuery({ c: saved && /^[1-9]\d*$/.test(saved) ? saved : "" }, "replace");
    }
  }, []);
  React.useEffect(() => {
    if (selectedId !== null) setLocalStorageValue(LAST_CONVERSATION_KEY, String(selectedId));
    else removeLocalStorageValue(LAST_CONVERSATION_KEY);
  }, [selectedId]);

  const selected = React.useMemo(() => convs.find((c) => c.id === selectedId) ?? null, [convs, selectedId]);
  const agentByKey = React.useMemo(() => new Map(agents.map((agent) => [agent.key, agent])), [agents]);
  const filteredConversations = React.useMemo(
    () => (agentFilter === null ? convs : convs.filter((conversation) => conversation.agent_key === agentFilter)),
    [convs, agentFilter],
  );
  const visibleConversations = React.useMemo(
    () => filteredConversations.slice(0, visibleConversationCount),
    [filteredConversations, visibleConversationCount],
  );
  // Pinned rows stay a flat block above the groups (server order = pinned_at DESC);
  // everything else is bucketed per agent, most-recently-active agent first.
  const pinnedConversations = React.useMemo(
    () => visibleConversations.filter(conversationIsPinned),
    [visibleConversations],
  );
  const agentGroups = React.useMemo(
    () =>
      groupByAgent(
        visibleConversations.filter((c) => !conversationIsPinned(c)),
        agentByKey,
      ),
    [visibleConversations, agentByKey],
  );
  // conversation agents: custom agents + conversational built-ins (role=assistant,
  // e.g. Auto / penetration testing). The orchestration built-ins (goals/planner/mainagent/worker)
  // are task-specific and stay hidden from the chat page.
  const chatAgents = React.useMemo(() => agents.filter((a) => !a.builtin || a.role === "assistant"), [agents]);
  const agentFilterOptions = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const conversation of convs) {
      counts.set(conversation.agent_key, (counts.get(conversation.agent_key) ?? 0) + 1);
    }
    // Include historical sources even if their Agent has since been disabled or deleted.
    const keys = new Set([...chatAgents.map((agent) => agent.key), ...counts.keys()]);
    if (agentFilter !== null) keys.add(agentFilter);
    return [...keys]
      .map((key) => ({ key, name: agentByKey.get(key)?.name || key, count: counts.get(key) ?? 0 }))
      .sort((a, b) => a.name.localeCompare(b.name, intlLocale));
  }, [convs, chatAgents, agentByKey, agentFilter]);
  const conversationCountLabel =
    agentFilter === null
      ? t("{count} total", { count: convs.length })
      : `${filteredConversations.length} / ${convs.length}`;

  function changeAgentFilter(key: string | null) {
    dispatch({ type: "agentFilterChanged", agentFilter: key });
    if (selectedId !== null && nextSelectedIdForAgentFilter(selectedId, convs, key) === null) {
      selectConversation(null);
    }
  }

  const selectedConversationCount = selectedConversationIds.size;
  const allConversationsSelected =
    filteredConversations.length > 0 && selectedConversationCount === filteredConversations.length;
  const someConversationsSelected = selectedConversationCount > 0 && !allConversationsSelected;
  let conversationHeaderChecked: boolean | "indeterminate" = false;
  if (allConversationsSelected) conversationHeaderChecked = true;
  else if (someConversationsSelected) conversationHeaderChecked = "indeterminate";

  const toggleConversationSelected = React.useCallback((id: number, checked: boolean) => {
    dispatch({ type: "conversationCheckedChanged", id, checked });
  }, []);

  function toggleAllConversations(checked: boolean) {
    if (checked) dispatch({ type: "selection/set", ids: filteredConversations.map((conversation) => conversation.id) });
    else dispatch({ type: "selection/cleared" });
  }

  const del = React.useCallback(
    async (id: number) => {
      try {
        await api.deleteConversation(id);
        setSelectedId((current) => (current === id ? null : current));
        dispatch({ type: "conversationDeleted", id });
        void reloadConvs();
      } catch (e) {
        toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
      }
    },
    [reloadConvs, setSelectedId],
  );

  async function deleteSelectedConversations() {
    const ids = [...selectedConversationIds];
    if (ids.length === 0 || bulkDeleting) return;
    dispatch({ type: "request/started", key: "bulkDelete" });
    const deleted = new Set<number>();
    const failed: { id: number; error: string }[] = [];
    try {
      for (let offset = 0; offset < ids.length; offset += 100) {
        const result = await api.deleteConversations(ids.slice(offset, offset + 100));
        for (const item of result.items) {
          if (item.ok) deleted.add(item.id);
          else failed.push({ id: item.id, error: item.error ?? t("conversation not found") });
        }
      }
      if (deleted.has(selectedId ?? -1)) selectConversation(null);
      if (deleted.size > 0) toast.success(t("Deleted {count} conversations", { count: deleted.size }));
      if (failed.length > 0) {
        const details = failed
          .slice(0, 3)
          .map((item) => `#${item.id} (${item.error})`)
          .join("; ");
        toast.error(
          t("Failed to delete {count} conversations: {details}", {
            count: failed.length,
            details: failed.length > 3 ? t("{items} etc.", { items: details }) : details,
          }),
        );
      }
      // Fully successful → return to the clean list; keep selection mode on if
      // some failed so the user can retry the remaining ones.
      dispatch({ type: "bulkDeleteSettled", deleted: [...deleted], allSucceeded: failed.length === 0 });
      void reloadConvs();
    } catch (error) {
      toast.error(t("Bulk delete failed: {error}", { error: (error as Error).message }));
      // Earlier batches may have succeeded: uncheck those and drop their drafts.
      for (const id of deleted) dispatch({ type: "conversationDeleted", id });
      void reloadConvs();
    } finally {
      dispatch({ type: "request/finished", key: "bulkDelete" });
    }
  }

  const togglePinned = React.useCallback(
    async (conversation: Conversation) => {
      const pinned = conversationIsPinned(conversation);
      try {
        await api.pinConversation(conversation.id, !pinned);
        void reloadConvs();
      } catch (e) {
        const error = (e as Error).message;
        toast.error(pinned ? t("Failed to unpin: {error}", { error }) : t("Failed to pin: {error}", { error }));
      }
    },
    [reloadConvs],
  );

  const startRename = React.useCallback((c: Conversation) => {
    dispatch({ type: "renameChanged", patch: { id: c.id, text: c.title || "" } });
  }, []);
  const setRenameText = React.useCallback((text: string) => dispatch({ type: "renameChanged", patch: { text } }), []);
  const commitRename = React.useCallback(
    async (id: number, value: string) => {
      const title = value.trim();
      dispatch({ type: "renameChanged", patch: { id: null } });
      if (!title) return;
      try {
        await api.renameConversation(id, title);
        void reloadConvs();
      } catch (e) {
        toast.error(t("Rename failed: {error}", { error: (e as Error).message }));
      }
    },
    [reloadConvs],
  );
  const cancelRename = React.useCallback(() => dispatch({ type: "renameChanged", patch: { id: null } }), []);

  return (
    <div
      data-content-padding="false"
      className="flex h-[calc(100svh-3rem)] min-w-0 flex-col overflow-hidden p-3 sm:p-4 md:h-[calc(100svh-4rem)] md:p-6"
    >
      <div className="grid min-h-0 min-w-0 flex-1 grid-cols-1 grid-rows-[minmax(10rem,15rem)_minmax(0,1fr)] gap-3 md:grid-cols-[18rem_minmax(0,1fr)] md:grid-rows-[minmax(0,1fr)] md:gap-4">
        {/* left: conversation list */}
        <div className="bg-card flex flex-col overflow-hidden rounded-lg border">
          <div className="flex flex-col gap-2 border-b p-2">
            <Button size="sm" className="w-full" onClick={() => selectConversation(null)}>
              <PlusIcon /> {t("New conversation")}
            </Button>
            <Select
              value={agentFilter === null ? "all" : `agent:${agentFilter}`}
              onValueChange={(value) => changeAgentFilter(value === "all" ? null : value.slice(6))}
              disabled={bulkDeleting}
            >
              <SelectTrigger size="sm" className="w-full min-w-0" aria-label={t("Filter conversations by agent")}>
                <Bot />
                <SelectValue placeholder={t("All agents")} />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">{t("All agents")}</SelectItem>
                  {agentFilterOptions.map((agent) => (
                    <SelectItem key={agent.key} value={`agent:${agent.key}`}>
                      {agent.name} ({agent.count})
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {convs.length > 0 &&
              (selectionMode ? (
                <div className="flex items-center gap-2 px-1">
                  <Checkbox
                    checked={conversationHeaderChecked}
                    onCheckedChange={(checked) => toggleAllConversations(checked === true)}
                    aria-label={t("Select all conversations matching the current filter")}
                    disabled={filteredConversations.length === 0 || bulkDeleting}
                  />
                  <span className="text-muted-foreground min-w-0 flex-1 text-xs tabular-nums">
                    {selectedConversationCount > 0
                      ? t("{count} selected", { count: selectedConversationCount })
                      : conversationCountLabel}
                  </span>
                  {selectedConversationCount > 0 && (
                    <Button
                      size="sm"
                      variant="destructive"
                      disabled={bulkDeleting}
                      onClick={() => dispatch({ type: "bulkDeleteOpenChanged", open: true })}
                    >
                      <Trash2Icon data-icon="inline-start" />
                      {t("Delete")}
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" onClick={() => dispatch({ type: "selectionModeExited" })}>
                    {t("Done")}
                  </Button>
                </div>
              ) : (
                <div className="flex items-center gap-2 px-1">
                  <span className="text-muted-foreground min-w-0 flex-1 text-xs tabular-nums">
                    {conversationCountLabel}
                  </span>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="text-muted-foreground"
                    onClick={() => dispatch({ type: "selectionModeEntered" })}
                    disabled={filteredConversations.length === 0}
                  >
                    <ListChecksIcon data-icon="inline-start" />
                    {t("Select")}
                  </Button>
                </div>
              ))}
          </div>
          <ScrollArea
            key={agentFilter === null ? "all" : `agent:${agentFilter}`}
            type="auto"
            className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!"
          >
            <div className="flex min-w-0 flex-col gap-0.5 p-2">
              {filteredConversations.length === 0 && (
                <p className="text-muted-foreground px-2 py-6 text-center text-xs">
                  {agentFilter === null ? t("No conversations yet") : t("No conversations for this agent")}
                </p>
              )}
              {pinnedConversations.map((c) => (
                <ConversationItem
                  key={c.id}
                  conv={c}
                  agent={agentByKey.get(c.agent_key)}
                  active={selectedId === c.id}
                  renaming={renamingId === c.id}
                  renameText={renamingId === c.id ? renameText : ""}
                  onSelect={selectConversation}
                  onStartRename={startRename}
                  onRenameText={setRenameText}
                  onCommitRename={commitRename}
                  onCancelRename={cancelRename}
                  onTogglePinned={togglePinned}
                  onDelete={del}
                  selectionMode={selectionMode}
                  selectedForDelete={selectedConversationIds.has(c.id)}
                  onSelectedForDeleteChange={toggleConversationSelected}
                />
              ))}
              {agentGroups.map((group) => {
                const collapsed = collapsedAgents.has(group.key);
                return (
                  <React.Fragment key={group.key}>
                    <AgentGroupHeader
                      group={group}
                      collapsed={collapsed}
                      hasActive={group.conversations.some((c) => c.id === selectedId)}
                      onToggle={toggleAgentCollapsed}
                    />
                    {!collapsed &&
                      group.conversations.map((c) => (
                        <ConversationItem
                          key={c.id}
                          conv={c}
                          agent={agentByKey.get(c.agent_key)}
                          showAgent={false}
                          active={selectedId === c.id}
                          renaming={renamingId === c.id}
                          renameText={renamingId === c.id ? renameText : ""}
                          onSelect={selectConversation}
                          onStartRename={startRename}
                          onRenameText={setRenameText}
                          onCommitRename={commitRename}
                          onCancelRename={cancelRename}
                          onTogglePinned={togglePinned}
                          onDelete={del}
                          selectionMode={selectionMode}
                          selectedForDelete={selectedConversationIds.has(c.id)}
                          onSelectedForDeleteChange={toggleConversationSelected}
                        />
                      ))}
                  </React.Fragment>
                );
              })}
              {visibleConversationCount < filteredConversations.length && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="mt-1 w-full"
                  onClick={() => dispatch({ type: "moreConversationsShown" })}
                >
                  {t("Load more")}
                </Button>
              )}
            </div>
          </ScrollArea>
        </div>

        {/* right: chat view */}
        <div className="bg-card flex min-w-0 flex-col overflow-hidden rounded-lg border">
          {selected ? (
            <ChatView
              key={selected.id}
              conv={selected}
              agents={agents}
              profiles={profiles}
              initial={draftByConv[selected.id]}
              onDraftChanged={saveDraft}
              onSendFailed={keepRejectedDraft}
              onAttachmentsUploaded={keepUploadedAttachments}
              onTitleMaybeChanged={reloadConvs}
              onConvUpdated={reloadConvs}
            />
          ) : sourceRequested ? (
            <div role="status" className="p-6 text-sm text-muted-foreground">
              {convsLoaded ? t("The conversation has been deleted") : t("Loading the conversation…")}
            </div>
          ) : (
            <DraftChat
              agents={chatAgents}
              profiles={profiles}
              defaultAgentKey={agentFilter}
              onStarted={(c, pending, select = true) => {
                // Insert the new conversation immediately so `selected` resolves to
                // it on this render (switching to ChatView right away, before the
                // async reloadConvs lands); reloadConvs then reconciles titles etc.
                dispatch({ type: "conversationStarted", conversation: c, pending });
                if (select) setSelectedId(c.id);
                void reloadConvs();
              }}
            />
          )}
        </div>
      </div>
      <AlertDialog open={bulkDeleteOpen} onOpenChange={(open) => dispatch({ type: "bulkDeleteOpenChanged", open })}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("Delete {count} selected conversations?", { count: selectedConversationCount })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                "Conversation messages and execution records will be deleted with them. This action cannot be undone.",
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={bulkDeleting}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={bulkDeleting || selectedConversationCount === 0}
              onClick={(event) => {
                event.preventDefault();
                void deleteSelectedConversations();
              }}
            >
              {bulkDeleting && <Loader2Icon data-icon="inline-start" className="animate-spin" />}
              {bulkDeleting ? t("Deleting") : t("Confirm delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
