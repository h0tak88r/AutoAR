import { ApiError, apiFetch, errorMessage } from "@/lib/api-fetch";

export const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024; // 4 MiB
export const DEFAULT_CHUNKED_UPLOAD_THRESHOLD = 8 * 1024 * 1024; // 8 MiB
export const DEFAULT_UPLOAD_CONCURRENCY = 4;
export const MIN_UPLOAD_CONCURRENCY = 1;
export const MAX_UPLOAD_CONCURRENCY = 8;

export type UploadFileStatus = "pending" | "uploading" | "paused" | "completed" | "failed" | "cancelled";

export interface FileUploadProgress {
  fileIndex: number;
  filename: string;
  loadedBytes: number;
  totalBytes: number;
  completedChunks: number;
  totalChunks: number;
  status: UploadFileStatus;
}

export interface UploadProgress {
  loadedBytes: number;
  totalBytes: number;
  percent: number;
  activeRequests: number;
  files: FileUploadProgress[];
}

export interface UploadOptions {
  concurrency?: number;
  chunkSize?: number;
  threshold?: number;
  maxRetries?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  signal?: AbortSignal;
  controller?: UploadController;
  onProgress?: (progress: UploadProgress) => void;
}

export type ChunkUploadTarget =
  | { target: "chat"; scope: "task" | "session" | "staging"; id: string }
  | { target: "workspace"; path: string };

interface InitResponse {
  uploadId: string;
  chunkSize: number;
  totalChunks: number;
  maxConcurrency?: number;
}

export function clampUploadConcurrency(value?: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return DEFAULT_UPLOAD_CONCURRENCY;
  }
  return Math.min(MAX_UPLOAD_CONCURRENCY, Math.max(MIN_UPLOAD_CONCURRENCY, Math.floor(value)));
}

export function shouldUseChunkedUpload(files: readonly File[], threshold = DEFAULT_CHUNKED_UPLOAD_THRESHOLD): boolean {
  if (files.length === 0) return false;
  // Require Blob.slice so synthetic file stubs in legacy tests keep using FormData.
  if (!files.every((f) => typeof f.slice === "function")) return false;
  return files.some((f) => f.size >= threshold);
}

export class UploadCancelledError extends Error {
  constructor(message = "Upload cancelled") {
    super(message);
    this.name = "UploadCancelledError";
  }
}

/**
 * Coordinates pause, resume, and cancellation across all files in an upload batch.
 */
export class UploadController {
  private _paused = false;
  private _cancelled = false;
  private resumeWaiters: Array<() => void> = [];
  private abortController = new AbortController();

  get paused(): boolean {
    return this._paused;
  }

  get cancelled(): boolean {
    return this._cancelled;
  }

  get signal(): AbortSignal {
    return this.abortController.signal;
  }

  pause(): void {
    if (this._cancelled) return;
    this._paused = true;
  }

  resume(): void {
    if (this._cancelled || !this._paused) return;
    this._paused = false;
    const waiters = this.resumeWaiters.splice(0);
    for (const resolve of waiters) resolve();
  }

  cancel(): void {
    if (this._cancelled) return;
    this._cancelled = true;
    this._paused = false;
    this.abortController.abort(new UploadCancelledError());
    const waiters = this.resumeWaiters.splice(0);
    for (const resolve of waiters) resolve();
  }

  async waitIfPaused(signal?: AbortSignal): Promise<void> {
    if (this._cancelled || signal?.aborted) throw new UploadCancelledError();
    if (!this._paused) return;
    await new Promise<void>((resolve, reject) => {
      const onResume = () => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      };
      const onAbort = () => {
        const idx = this.resumeWaiters.indexOf(onResume);
        if (idx >= 0) this.resumeWaiters.splice(idx, 1);
        reject(new UploadCancelledError());
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      this.resumeWaiters.push(onResume);
    });
    if (this._cancelled || signal?.aborted) throw new UploadCancelledError();
  }
}

function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new UploadCancelledError());
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new UploadCancelledError());
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function combineSignals(a?: AbortSignal, b?: AbortSignal): AbortSignal | undefined {
  if (!a) return b;
  if (!b) return a;
  const ctl = new AbortController();
  const forward = (src: AbortSignal) => {
    if (!ctl.signal.aborted) ctl.abort(src.reason);
  };
  if (a.aborted) forward(a);
  else a.addEventListener("abort", () => forward(a), { once: true });
  if (b.aborted) forward(b);
  else b.addEventListener("abort", () => forward(b), { once: true });
  return ctl.signal;
}

async function initSession(
  target: ChunkUploadTarget,
  file: File,
  chunkSize: number,
  signal?: AbortSignal,
): Promise<InitResponse> {
  const payload =
    target.target === "chat"
      ? {
          target: "chat",
          scope: target.scope,
          id: target.id,
          filename: file.name,
          totalSize: file.size,
          chunkSize,
        }
      : {
          target: "workspace",
          path: target.path,
          filename: file.name,
          totalSize: file.size,
          chunkSize,
        };
  const r = await apiFetch("/uploads/init", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal,
  });
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `POST /uploads/init: ${r.status}`), r.status);
  }
  return r.json() as Promise<InitResponse>;
}

const CANCEL_CLEANUP_TIMEOUT_MS = 5000;

async function cancelSessionBestEffort(uploadId: string): Promise<void> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), CANCEL_CLEANUP_TIMEOUT_MS);
  try {
    await apiFetch(`/uploads/${encodeURIComponent(uploadId)}`, { method: "DELETE", signal: ctl.signal });
  } catch {
    // Best-effort cleanup; TTL reaper removes stale sessions if this fails.
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Uploads one or more files using bounded parallel chunked HTTP requests,
 * sharing a single global concurrency budget across all files in the batch.
 */
export async function uploadFilesChunked<T = Record<string, unknown>>(
  target: ChunkUploadTarget,
  files: File[],
  options: UploadOptions = {},
): Promise<T[]> {
  if (files.length === 0) return [];

  const concurrency = clampUploadConcurrency(options.concurrency);
  const requestedChunkSize = options.chunkSize ?? DEFAULT_CHUNK_SIZE;
  const maxRetries = Math.max(0, options.maxRetries ?? 3);
  const baseDelayMs = Math.max(0, options.baseDelayMs ?? 150);
  const maxDelayMs = Math.max(baseDelayMs, options.maxDelayMs ?? 2000);

  const controller = options.controller ?? new UploadController();
  const batchAbort = new AbortController();
  const signal = combineSignals(combineSignals(options.signal, controller.signal), batchAbort.signal);

  const fileStates: FileUploadProgress[] = files.map((file, fileIndex) => ({
    fileIndex,
    filename: file.name,
    loadedBytes: 0,
    totalBytes: file.size,
    completedChunks: 0,
    totalChunks: file.size === 0 ? 0 : Math.ceil(file.size / requestedChunkSize),
    status: "pending",
  }));

  const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
  let activeRequests = 0;

  const emitProgress = () => {
    if (!options.onProgress) return;
    const loadedBytes = fileStates.reduce((sum, f) => sum + f.loadedBytes, 0);
    const percent = totalBytes === 0 ? 100 : Math.min(100, Math.round((loadedBytes / totalBytes) * 100));
    options.onProgress({
      loadedBytes,
      totalBytes,
      percent,
      activeRequests,
      files: fileStates.map((f) => ({ ...f })),
    });
  };

  // Single bounded scheduler shared across init, chunk PUTs, complete POSTs,
  // and cancel DELETEs so total in-flight HTTP requests never exceed `concurrency`.
  const waitQueue: Array<() => void> = [];
  const scheduleRequest = async <R>(fn: () => Promise<R>): Promise<R> => {
    if (activeRequests >= concurrency) {
      await new Promise<void>((resolve) => {
        waitQueue.push(resolve);
      });
    }
    activeRequests++;
    try {
      emitProgress();
      return await fn();
    } finally {
      activeRequests--;
      const next = waitQueue.shift();
      if (next) {
        next();
      }
      emitProgress();
    }
  };

  emitProgress();

  // Initialize upload sessions sequentially (fast metadata calls) so every file
  // has an uploadId and we can clean up any active sessions on failure/cancel.
  const sessions: InitResponse[] = [];
  const completedSessionIds = new Set<string>();
  const results = new Array<T>(files.length);

  try {
    for (let i = 0; i < files.length; i++) {
      if (signal?.aborted) throw new UploadCancelledError();
      await controller.waitIfPaused(signal);
      const sess = await scheduleRequest(() => initSession(target, files[i], requestedChunkSize, signal));
      sessions.push(sess);
      fileStates[i].totalChunks = sess.totalChunks;
      if (sess.totalChunks === 0) {
        fileStates[i].status = "uploading";
      }
    }

    // Build shared chunk task queue across all files so total in-flight requests
    // never exceed `concurrency` (neither per-file nor across multiple files).
    interface ChunkTask {
      fileIndex: number;
      chunkIndex: number;
      start: number;
      end: number;
    }

    const tasks: ChunkTask[] = [];
    const remainingChunks = new Array<number>(files.length).fill(0);

    for (let fileIndex = 0; fileIndex < files.length; fileIndex++) {
      const sess = sessions[fileIndex];
      const file = files[fileIndex];
      remainingChunks[fileIndex] = sess.totalChunks;
      for (let chunkIndex = 0; chunkIndex < sess.totalChunks; chunkIndex++) {
        const start = chunkIndex * sess.chunkSize;
        const end = Math.min(file.size, start + sess.chunkSize);
        tasks.push({ fileIndex, chunkIndex, start, end });
      }
    }

    // Track per-file completion promises so duplicate workspace filenames complete in batch order.
    const completionWaiters = files.map(() => {
      let resolve!: () => void;
      let reject!: (err: unknown) => void;
      const promise = new Promise<void>((res, rej) => {
        resolve = res;
        reject = rej;
      });
      // Prevent unhandled rejection if batch aborts before a waiter is awaited.
      promise.catch(() => {
        /* handled by caller */
      });
      return { promise, resolve, reject };
    });

    const prevSameNameIdx = new Array<number>(files.length).fill(-1);
    if (target.target === "workspace") {
      const lastByName = new Map<string, number>();
      for (let i = 0; i < files.length; i++) {
        const base = files[i].name.split(/[/\\]/).pop() ?? files[i].name;
        if (lastByName.has(base)) {
          prevSameNameIdx[i] = lastByName.get(base) as number;
        }
        lastByName.set(base, i);
      }
    }

    const awaitDependency = async (depPromise: Promise<void>) => {
      if (!signal) {
        await depPromise;
        return;
      }
      if (signal.aborted) {
        throw new UploadCancelledError();
      }
      await new Promise<void>((resolve, reject) => {
        const onAbort = () => reject(new UploadCancelledError());
        signal.addEventListener("abort", onAbort, { once: true });
        depPromise.then(
          () => {
            signal.removeEventListener("abort", onAbort);
            resolve();
          },
          (err) => {
            signal.removeEventListener("abort", onAbort);
            reject(err);
          },
        );
      });
    };

    const completeFile = async (fileIndex: number) => {
      try {
        if (prevSameNameIdx[fileIndex] >= 0) {
          await awaitDependency(completionWaiters[prevSameNameIdx[fileIndex]].promise);
        }
        const sess = sessions[fileIndex];
        const r = await scheduleRequest(() =>
          apiFetch(`/uploads/${encodeURIComponent(sess.uploadId)}/complete`, {
            method: "POST",
            signal,
          }),
        );
        if (!r.ok) {
          throw new ApiError(await errorMessage(r, `POST /uploads/${sess.uploadId}/complete: ${r.status}`), r.status);
        }
        const data = (await r.json()) as T;
        completedSessionIds.add(sess.uploadId);
        results[fileIndex] = data;
        fileStates[fileIndex].status = "completed";
        emitProgress();
        completionWaiters[fileIndex].resolve();
      } catch (err) {
        completionWaiters[fileIndex].reject(err);
        throw err;
      }
    };

    let nextTaskIdx = 0;
    let fatalError: unknown = null;
    const workerCount = Math.min(concurrency, Math.max(1, tasks.length));

    const uploadChunkWithRetry = async (task: ChunkTask) => {
      const sess = sessions[task.fileIndex];
      const file = files[task.fileIndex];
      const blob = file.slice(task.start, task.end);
      const chunkSize = task.end - task.start;

      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        if (signal?.aborted) throw new UploadCancelledError();
        await controller.waitIfPaused(signal);

        fileStates[task.fileIndex].status = "uploading";
        let resp: Response;
        try {
          resp = await scheduleRequest(() =>
            apiFetch(`/uploads/${encodeURIComponent(sess.uploadId)}/chunks/${task.chunkIndex}`, {
              method: "PUT",
              headers: { "Content-Type": "application/octet-stream" },
              body: blob,
              signal,
            }),
          );
        } catch (err) {
          if (signal?.aborted || err instanceof UploadCancelledError) {
            throw new UploadCancelledError();
          }
          // apiFetch throws on 401/403 before the response status check below.
          if (err instanceof ApiError && !isRetryableStatus(err.status)) throw err;
          if (attempt < maxRetries) {
            const delay = Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
            await sleep(delay, signal);
            continue;
          }
          throw err;
        }

        if (!resp.ok) {
          const msg = await errorMessage(
            resp,
            `PUT /uploads/${sess.uploadId}/chunks/${task.chunkIndex}: ${resp.status}`,
          );
          const err = new ApiError(msg, resp.status);
          if (attempt < maxRetries && isRetryableStatus(resp.status)) {
            const delay = Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
            await sleep(delay, signal);
            continue;
          }
          throw err;
        }
        fileStates[task.fileIndex].completedChunks++;
        fileStates[task.fileIndex].loadedBytes += chunkSize;
        emitProgress();
        return;
      }
    };

    const runWorker = async () => {
      while (fatalError === null) {
        if (signal?.aborted) {
          fatalError = new UploadCancelledError();
          return;
        }
        await controller.waitIfPaused(signal);
        const idx = nextTaskIdx++;
        if (idx >= tasks.length) return;
        const task = tasks[idx];
        try {
          await uploadChunkWithRetry(task);
          remainingChunks[task.fileIndex]--;
          if (remainingChunks[task.fileIndex] === 0) {
            await completeFile(task.fileIndex);
          }
        } catch (err) {
          fileStates[task.fileIndex].status = signal?.aborted ? "cancelled" : "failed";
          emitProgress();
          if (fatalError === null) {
            fatalError = err;
            batchAbort.abort(err);
          }
          return;
        }
      }
    };

    // Schedule zero-byte completions alongside chunk workers so a zero-byte file
    // following a same-name non-empty file does not deadlock before workers start.
    const zeroByteCompletions: Promise<void>[] = [];
    for (let i = 0; i < files.length; i++) {
      if (sessions[i].totalChunks === 0) {
        zeroByteCompletions.push(
          completeFile(i).catch((err) => {
            if (fatalError === null) {
              fatalError = err;
              batchAbort.abort(err);
            }
          }),
        );
      }
    }

    const workerPromises = tasks.length > 0 ? Array.from({ length: workerCount }, () => runWorker()) : [];

    await Promise.all([...zeroByteCompletions, ...workerPromises]);
    if (fatalError !== null) {
      for (const w of completionWaiters) {
        w.reject(fatalError);
      }
      throw fatalError;
    }
    return results;
  } catch (err) {
    await Promise.all(
      sessions
        .filter((s) => !completedSessionIds.has(s.uploadId))
        .map((s) => scheduleRequest(() => cancelSessionBestEffort(s.uploadId))),
    );
    throw err;
  }
}
