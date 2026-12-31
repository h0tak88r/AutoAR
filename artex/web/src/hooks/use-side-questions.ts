"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { toast } from "sonner";

import { t } from "@/i18n";
import { openSSE } from "@/lib/api";
import { loadWithDeadline, setVisibleInterval } from "@/lib/polling";
import { randomId } from "@/lib/random-id";
import { isBtwCommand, type SideExchange, type SideHistory, sideAPI } from "@/lib/side-questions";

function merge(old: SideExchange[], incoming: SideExchange[]) {
  const byID = new Map(old.map((item) => [item.id, item]));
  for (const item of incoming) {
    if ((byID.get(item.id)?.sequence ?? -1) <= item.sequence) byID.set(item.id, item);
  }
  return [...byID.values()].sort((a, b) => a.ordinal - b.ordinal);
}

// Replace cached exchanges with an authoritative first page while retaining
// newer SSE state for the same exchange and preserving ordinal order.
function replaceHistory(old: SideExchange[], incoming: SideExchange[]) {
  const ids = new Set(incoming.map((item) => item.id));
  return merge(old, incoming).filter((item) => ids.has(item.id));
}

export function useSideQuestions(parent: string | null) {
  const [stateParent, setStateParent] = useState(parent);
  const current = stateParent === parent;
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<SideExchange[]>([]);
  const [snapshot, setSnapshot] = useState<SideHistory["snapshot"]>(null);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [nextCursor, setNextCursor] = useState(0);
  const [error, setError] = useState("");
  const [loadError, setLoadError] = useState("");
  const epoch = useRef(0);
  const historyVersion = useRef(0);
  const requests = useRef({ started: 0, first: 0, older: 0 });
  const streamOwner = useRef<string | undefined>(undefined);
  // Clearing history removes the ID, but a late POST can still refer to an
  // ordinal we already saw. New questions receive strictly higher ordinals.
  const newest = useRef<{ id?: string; ordinal: number }>({ ordinal: 0 });
  const [streamEpoch, setStreamEpoch] = useState(0);
  const submitting = useRef(false);
  const retry = useRef<{ question: string; id: string } | null>(null);
  const accepted = useRef<{ id: string; question: string } | null>(null);
  const running = current ? items.find((item) => item.status === "running") : undefined;
  const runningID = running?.id;

  // A poll can observe the final answer before the POST returns, even behind
  // a newer question. Check the merged history once submission settles.
  useEffect(() => {
    const pending = accepted.current;
    if (!pending || busy || !current) return;
    const item = items.find((entry) => entry.id === pending.id);
    // An absent exchange can still be on an older page.
    if (item?.status === "running" || (!item && nextCursor > 0)) return;
    accepted.current = null;
    if (item?.status === "failed" || item?.status === "interrupted") {
      setDraft((old) => old || pending.question);
    }
  }, [items, busy, current, nextCursor]);

  const load = useCallback(
    async (before = 0, access = before > 0) => {
      if (!parent) return;
      const version = epoch.current;
      const history = historyVersion.current;
      // Only a successful response supersedes an earlier read of the same page.
      // A failed poll must not discard a successful panel refresh.
      const page = before ? "older" : "first";
      const request = ++requests.current.started;
      const isCurrent = () =>
        version === epoch.current && history === historyVersion.current && request > requests.current[page];
      try {
        const data = await loadWithDeadline((signal) => sideAPI.history(parent, before, access, signal), 30_000);
        if (!isCurrent()) return;
        requests.current[page] = request;
        // A poll can extend the loaded pages only if it still contains the
        // previous newest exchange. After expiry or a gap of a full page,
        // replace the history and its cursor together.
        const replace =
          before === 0 && (!data.next_cursor || !data.items.some((item) => item.id === newest.current.id));
        if (!before) {
          newest.current = data.items[0] ?? { ordinal: newest.current.ordinal };
          // Stop accepting old events before React cleans up the previous stream.
          if (!data.items.some((item) => item.id === streamOwner.current && item.status === "running")) {
            streamOwner.current = undefined;
          }
          setSnapshot(data.snapshot);
        }
        if (replace) requests.current.older = requests.current.started;
        if (before || replace) setNextCursor(data.next_cursor);
        setItems((old) => (replace ? replaceHistory(old, data.items) : merge(old, data.items)));
        setLoadError("");
      } catch (err) {
        if (isCurrent()) setLoadError((err as Error).message);
      } finally {
        if (!before && version === epoch.current && history === historyVersion.current) setLoading(false);
      }
    },
    [parent],
  );

  useEffect(() => {
    epoch.current++;
    historyVersion.current++;
    newest.current = { ordinal: 0 };
    setStateParent(parent);
    setItems([]);
    setSnapshot(null);
    setNextCursor(0);
    setDraft("");
    setError("");
    setLoadError("");
    setBusy(false);
    submitting.current = false;
    retry.current = null;
    accepted.current = null;
    if (!parent) {
      setOpen(false);
      setLoading(false);
      return;
    }
    setLoading(true);
    void load();
    return () => {
      epoch.current++;
    };
  }, [parent, load]);

  useEffect(() => {
    if (!open || !parent) return;
    void load(0, true);
    return setVisibleInterval(() => load(), 2000);
  }, [open, parent, load]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: Reconnect after a clear attempt invalidates older callbacks.
  useEffect(() => {
    if (!runningID) return;
    const version = epoch.current;
    streamOwner.current = runningID;
    const active = () => version === epoch.current && streamOwner.current === runningID;
    const stream = openSSE(`/api/side-questions/${runningID}/events`);
    stream.addEventListener("snapshot", (event) => {
      if (!active()) return;
      try {
        const item = JSON.parse((event as MessageEvent).data) as SideExchange;
        if (item.id !== runningID) return;
        setItems((old) => merge(old, [item]));
        if (item.status !== "running") stream.close();
      } catch {
        setError(t("Failed to parse side-question data; please reopen the panel"));
      }
    });
    const onCleared = (event: Event) => {
      stream.close();
      if (!active()) return;
      streamOwner.current = undefined;
      historyVersion.current++;
      newest.current = { ordinal: newest.current.ordinal };
      if (accepted.current?.id === runningID) accepted.current = null;
      // A reconnect can miss "cleared" entirely if the session expired offline.
      if (event.type === "notfound") setSnapshot(null);
      setItems([]);
      setNextCursor(0);
      setLoading(false);
    };
    stream.addEventListener("cleared", onCleared);
    stream.addEventListener("notfound", onCleared);
    return () => stream.close();
  }, [runningID, streamEpoch]);

  const ask = async (input: string) => {
    const question = input.trim();
    if (!parent || !question || submitting.current || running) return;
    const version = epoch.current;
    submitting.current = true;
    setBusy(true);
    setError("");
    setDraft(question);
    setOpen(true);
    if (retry.current?.question !== question) retry.current = { question, id: randomId() };
    try {
      const item = await sideAPI.ask(parent, question, retry.current.id);
      if (version !== epoch.current) return;
      retry.current = null;
      setDraft((draft) => (draft === question ? "" : draft));
      accepted.current = { id: item.id, question };
      if (item.ordinal <= newest.current.ordinal && item.id !== newest.current.id) return;
      // Only a first page can replace the accepted item. Keep earlier pages
      // in flight until a refresh actually replaces the history.
      requests.current.first = requests.current.started;
      setItems((old) => merge(old, [item]));
      void load();
    } catch (err) {
      if (version === epoch.current) {
        setError((err as Error).message);
      }
    } finally {
      if (version === epoch.current) {
        submitting.current = false;
        setBusy(false);
      }
    }
  };

  const handleCommand = (text: string, clear: () => void) => {
    if (!parent || !isBtwCommand(text)) return false;
    const question = text.trim().slice(4).trim();
    setOpen(true);
    clear();
    if (question) {
      setDraft(question);
      void ask(question);
    }
    return true;
  };

  const clear = async () => {
    const latest = items.at(-1)?.id;
    if (!current || !parent || !latest || submitting.current) return;
    submitting.current = true;
    setBusy(true);
    const version = ++epoch.current;
    historyVersion.current++;
    try {
      await sideAPI.clear(parent, latest);
      if (version !== epoch.current) return;
      historyVersion.current++;
      newest.current = { ordinal: newest.current.ordinal };
      setItems([]);
      setNextCursor(0);
      setLoading(false);
      setError("");
      retry.current = null;
      accepted.current = null;
    } catch (err) {
      if (version === epoch.current) toast.error((err as Error).message);
    } finally {
      if (version === epoch.current) {
        submitting.current = false;
        setBusy(false);
        setStreamEpoch((value) => value + 1);
        void load();
      }
    }
  };

  const stop = async () => {
    if (running) {
      try {
        await sideAPI.cancel(running.id);
      } catch (err) {
        toast.error((err as Error).message);
      }
    }
  };
  return {
    open,
    setOpen,
    items: current ? items : [],
    snapshot: current ? snapshot : null,
    draft: current ? draft : "",
    setDraft,
    busy: current && busy,
    loading: !current || loading,
    error: current ? error || loadError : "",
    running,
    nextCursor: current ? nextCursor : 0,
    load,
    ask,
    handleCommand,
    clear,
    stop,
    enabled: !!parent,
  };
}

export type SideQuestions = ReturnType<typeof useSideQuestions>;
