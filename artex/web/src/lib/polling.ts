// Concurrent refreshes of the same resource share one request. Separate loaders
// can refresh independently, even when one resource takes longer to respond.
export function createNonOverlappingLoader(load: () => Promise<void>): () => Promise<void> {
  let pending: Promise<void> | undefined;
  return () => {
    pending ??= Promise.resolve()
      .then(load)
      .finally(() => {
        pending = undefined;
      });
    return pending;
  };
}

// Abort a stale or superseded read and settle its caller even if the network ignores abort.
export function loadWithDeadline<T>(
  load: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
  parentSignal?: AbortSignal,
): Promise<T> {
  const controller = new AbortController();
  let cleanup: (() => void) | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    const cancel = (reason: unknown) => {
      controller.abort(reason);
      reject(reason);
    };
    const onAbort = () => cancel(parentSignal?.reason ?? new Error("Request cancelled"));
    if (parentSignal?.aborted) {
      onAbort();
      return;
    }
    const timer = setTimeout(() => cancel(new Error("Request timed out")), timeoutMs);
    parentSignal?.addEventListener("abort", onAbort, { once: true });
    cleanup = () => {
      clearTimeout(timer);
      parentSignal?.removeEventListener("abort", onAbort);
    };
  });
  const request = Promise.resolve().then(() => {
    if (controller.signal.aborted) throw controller.signal.reason;
    return load(controller.signal);
  });
  return Promise.race([request, deadline]).finally(cleanup);
}

// Background browser tabs must not keep downloading snapshots. A poll that
// returns a promise completes before the next interval starts; focus refreshes
// immediately, without creating a second request while one is still running.
// In AutoAR this app stays loaded in a frame while another page of AutoAR is
// open. The tab is visible then, so the poll goes on, but without its request.
export function setVisibleInterval(callback: () => unknown | Promise<unknown>, delay: number): () => void {
  let stopped = false;
  let running = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const visible = () => typeof document === "undefined" || document.visibilityState !== "hidden";
  const clear = () => {
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
  };
  const schedule = () => {
    clear();
    if (!stopped && visible()) timer = setTimeout(() => void run(), delay);
  };
  const run = async () => {
    clear();
    if (stopped || running || !visible()) return;
    if (frameHidden()) {
      schedule();
      return;
    }
    running = true;
    try {
      await callback();
    } catch {
      // Existing loaders own their error UI; transient polling failures retry.
    } finally {
      running = false;
      schedule();
    }
  };
  const onVisibility = () => {
    clear();
    if (visible()) void run();
  };
  if (typeof document !== "undefined") document.addEventListener("visibilitychange", onVisibility);
  schedule();
  return () => {
    stopped = true;
    clear();
    if (typeof document !== "undefined") document.removeEventListener("visibilitychange", onVisibility);
  };
}

// frameHidden tells that AutoAR shows another page than this app's frame.
export function frameHidden(): boolean {
  try {
    return typeof window !== "undefined" && window.frameElement?.getClientRects().length === 0;
  } catch {
    return false;
  }
}

// Drain a completed turn's remaining pages before stopping. Only fast-follow
// a page that advances the cursor, so a stale response cannot spin the poller.
export function conversationPollDelay(
  since: number,
  page: { cursor: number; running: boolean; hasMore: boolean },
  initialHistory: "loaded" | "failed",
): number | null {
  // A failed history request replays from zero. Pace the entire replay, even
  // after the first page advances the cursor, without dropping the final page.
  if (page.hasMore && page.cursor > since) return initialHistory === "loaded" ? 0 : 1000;
  return page.running ? 1000 : null;
}
