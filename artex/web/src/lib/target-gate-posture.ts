// A posture read must settle even if a network shim or proxy ignores abort.
// The request is aborted at the deadline, while the race releases the UI's
// pending state regardless of when the underlying fetch settles.
function requestWithDeadline<T>(load: (signal: AbortSignal) => Promise<T>, timeoutMs: number) {
  const controller = new AbortController();
  let rejectDeadline: (error: Error) => void = () => undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    rejectDeadline = reject;
  });
  const timer = setTimeout(() => {
    controller.abort();
    rejectDeadline(new Error("target-gate posture request timed out"));
  }, timeoutMs);
  const promise = Promise.race([Promise.resolve().then(() => load(controller.signal)), deadline]).finally(() => {
    clearTimeout(timer);
  });
  return {
    promise,
    cancel: () => {
      controller.abort();
      rejectDeadline(new Error("target-gate posture request cancelled"));
    },
  };
}

export function createPostureRefresher<T>(
  load: (signal: AbortSignal) => Promise<T>,
  onResult: (value: T) => void,
  onUnavailable: () => void,
  timeoutMs = 5_000,
) {
  let pending: Promise<void> | null = null;
  let activeCancel: (() => void) | null = null;
  let queued = false;
  let disposed = false;

  const refresh = (): Promise<void> => {
    if (disposed) return Promise.resolve();
    if (pending !== null) {
      queued = true;
      return pending;
    }
    const request = requestWithDeadline(load, timeoutMs);
    activeCancel = request.cancel;
    pending = request.promise
      .then((value) => {
        if (!disposed) onResult(value);
      })
      .catch(() => {
        if (!disposed) onUnavailable();
      })
      .finally(() => {
        pending = null;
        activeCancel = null;
        if (queued && !disposed) {
          queued = false;
          void refresh();
        }
      });
    return pending;
  };

  return {
    refresh,
    dispose: () => {
      disposed = true;
      activeCancel?.();
    },
  };
}

export type TargetGatePostureCounts = { ungated: number; optedOut: number; turbo: number };

// readPostureCounts validates a posture response. Invalid gate counts make the whole posture
// unknown (null). The Turbo count is independent of them: an older backend omits it, so a missing
// or invalid value reads as 0 and never turns a valid gate posture into "unavailable".
export function readPostureCounts(result: {
  ungated_unfinished_tasks: number;
  explicit_opt_out_tasks: number;
  turbo_unfinished_tasks?: number;
}): TargetGatePostureCounts | null {
  if (
    !Number.isSafeInteger(result.ungated_unfinished_tasks) ||
    !Number.isSafeInteger(result.explicit_opt_out_tasks) ||
    result.ungated_unfinished_tasks < 0 ||
    result.explicit_opt_out_tasks < 0 ||
    result.explicit_opt_out_tasks > result.ungated_unfinished_tasks
  ) {
    return null;
  }
  const turbo = result.turbo_unfinished_tasks;
  return {
    ungated: result.ungated_unfinished_tasks,
    optedOut: result.explicit_opt_out_tasks,
    turbo: typeof turbo === "number" && Number.isSafeInteger(turbo) && turbo > 0 ? turbo : 0,
  };
}
