import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
function moduleFor(name, globals = {}) {
  const output = ts.transpileModule(fs.readFileSync(path.join(web, "src/lib", name + ".ts"), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  vm.runInNewContext(output, { exports, ...globals });
  return exports;
}
function setup(hidden = false, frameElement = null) {
  let sequence = 0;
  const timers = new Map();
  const listeners = new Set();
  const document = {
    visibilityState: hidden ? "hidden" : "visible",
    addEventListener: (_, callback) => listeners.add(callback),
    removeEventListener: (_, callback) => listeners.delete(callback),
  };
  const { setVisibleInterval } = moduleFor("polling", {
    document,
    window: { frameElement },
    setTimeout: (callback) => {
      const id = ++sequence;
      timers.set(id, callback);
      return id;
    },
    clearTimeout: (id) => timers.delete(id),
  });
  return {
    setVisibleInterval,
    timers,
    listeners,
    visibility(hidden) {
      document.visibilityState = hidden ? "hidden" : "visible";
      for (const callback of listeners) callback();
    },
    tick() {
      const entries = [...timers];
      timers.clear();
      for (const [, callback] of entries) callback();
    },
  };
}
async function settle() {
  for (let i = 0; i < 8; i++) await Promise.resolve();
}
test("a frame AutoAR has hidden makes no requests and goes on when it is shown", async () => {
  let boxes = [];
  const s = setup(false, { getClientRects: () => boxes });
  let calls = 0;
  const stop = s.setVisibleInterval(() => {
    calls++;
  }, 5000);
  s.tick();
  s.tick();
  await settle();
  assert.equal(calls, 0);
  assert.equal(s.timers.size, 1);
  boxes = [{}];
  s.tick();
  await settle();
  assert.equal(calls, 1);
  stop();
  assert.equal(s.timers.size, 0);
});
test("hidden tabs make no scheduled requests; returning refreshes immediately and cleanup stops work", async () => {
  const s = setup(true);
  let calls = 0;
  const stop = s.setVisibleInterval(() => {
    calls++;
  }, 5000);
  s.tick();
  await settle();
  assert.equal(calls, 0);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 1);
  assert.equal(s.timers.size, 1);
  s.visibility(true);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  stop();
  s.tick();
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  assert.equal(s.listeners.size, 0);
  assert.equal(s.timers.size, 0);
});
test("a slow poll cannot overlap on timer or visibility changes; dispose while running cannot revive it", async () => {
  const s = setup();
  let calls = 0;
  let release;
  const stop = s.setVisibleInterval(() => {
    calls++;
    return new Promise((resolve) => {
      release = resolve;
    });
  }, 2000);
  s.tick();
  assert.equal(calls, 1);
  s.visibility(true);
  s.visibility(false);
  s.tick();
  assert.equal(calls, 1);
  release();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  assert.equal(calls, 2);
  stop();
  release();
  await settle();
  assert.equal(s.timers.size, 0);
});
test("a failed background refresh retries on the next interval", async () => {
  const s = setup();
  let calls = 0;
  const stop = s.setVisibleInterval(async () => {
    if (++calls === 1) throw Error("temporary");
  }, 1000);
  s.tick();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  await settle();
  assert.equal(calls, 2);
  stop();
});

test("independent loaders share pending requests without blocking one another", async () => {
  const { createNonOverlappingLoader } = moduleFor("polling");
  let trafficCalls = 0;
  let hostCalls = 0;
  let finishTraffic;
  let finishHosts;
  const traffic = createNonOverlappingLoader(() => {
    trafficCalls++;
    return new Promise((resolve) => {
      finishTraffic = resolve;
    });
  });
  const hosts = createNonOverlappingLoader(() => {
    hostCalls++;
    return new Promise((resolve) => {
      finishHosts = resolve;
    });
  });
  const currentTraffic = traffic();
  const currentHosts = hosts();
  assert.equal(traffic(), currentTraffic);
  assert.equal(hosts(), currentHosts);
  await settle();
  finishTraffic();
  await currentTraffic;
  const nextTraffic = traffic();
  await settle();
  assert.equal(trafficCalls, 2);
  assert.equal(hosts(), currentHosts);
  assert.equal(hostCalls, 1);
  finishTraffic();
  finishHosts();
  await Promise.all([nextTraffic, currentHosts]);
});

test("a rejected load releases its own pending request", async () => {
  const { createNonOverlappingLoader } = moduleFor("polling");
  let calls = 0;
  const load = createNonOverlappingLoader(() => {
    calls++;
    if (calls === 1) throw new Error("synchronous failure");
    if (calls === 2) return Promise.reject(new Error("asynchronous failure"));
    return Promise.resolve();
  });
  await assert.rejects(load(), /synchronous failure/);
  await assert.rejects(load(), /asynchronous failure/);
  await load();
  assert.equal(calls, 3);
});

test("a timed-out read aborts, releases its loader and ignores a late result", async () => {
  let timerId = 0;
  const timers = new Map();
  const { createNonOverlappingLoader, loadWithDeadline } = moduleFor("polling", {
    AbortController,
    setTimeout(callback) {
      const id = ++timerId;
      timers.set(id, callback);
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
  });
  let calls = 0;
  let firstSignal;
  let finishLate;
  const results = [];
  let failures = 0;
  const load = createNonOverlappingLoader(async () => {
    try {
      const result = await loadWithDeadline((signal) => {
        calls++;
        if (calls === 1) {
          firstSignal = signal;
          return new Promise((resolve) => {
            finishLate = resolve;
          });
        }
        return Promise.resolve("fresh");
      }, 30_000);
      results.push(result);
    } catch {
      failures++;
    }
  });
  const pending = load();
  await settle();
  assert.equal(load(), pending);
  assert.equal(calls, 1);
  assert.equal(firstSignal.aborted, false);
  assert.equal(timers.size, 1);
  for (const callback of [...timers.values()]) callback();
  await pending;
  assert.equal(firstSignal.aborted, true);
  assert.equal(failures, 1);
  await load();
  finishLate("old");
  await settle();
  assert.equal(calls, 2);
  assert.deepEqual(results, ["fresh"]);
  assert.equal(timers.size, 0);
});

test("cancelling a superseded read aborts and clears its deadline", async () => {
  let timerId = 0;
  const timers = new Map();
  const { loadWithDeadline } = moduleFor("polling", {
    AbortController,
    setTimeout(callback) {
      const id = ++timerId;
      timers.set(id, callback);
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
  });
  const parent = new AbortController();
  let requestSignal;
  const request = loadWithDeadline(
    (signal) => {
      requestSignal = signal;
      return new Promise(() => {
        // Model a network layer that never settles.
      });
    },
    30_000,
    parent.signal,
  );
  await settle();
  assert.equal(requestSignal.aborted, false);
  assert.equal(timers.size, 1);
  parent.abort();
  await assert.rejects(request, { name: "AbortError" });
  assert.equal(requestSignal.aborted, true);
  assert.equal(timers.size, 0);

  let calls = 0;
  await assert.rejects(
    loadWithDeadline(
      () => {
        calls++;
        return Promise.resolve();
      },
      30_000,
      parent.signal,
    ),
    { name: "AbortError" },
  );
  assert.equal(calls, 0);
  assert.equal(timers.size, 0);
});

test("conversation polling drains the tail after a turn ends and stops at the last page", () => {
  const { conversationPollDelay } = moduleFor("polling");
  assert.equal(conversationPollDelay(0, { cursor: 1000, running: false, hasMore: true }, "loaded"), 0);
  assert.equal(conversationPollDelay(1000, { cursor: 1001, running: false, hasMore: false }, "loaded"), null);
  assert.equal(conversationPollDelay(1001, { cursor: 1001, running: true, hasMore: false }, "loaded"), 1000);
  assert.equal(conversationPollDelay(1001, { cursor: 1001, running: false, hasMore: true }, "loaded"), null);
});

test("a failed initial history load paces every replay page even after the turn ends", () => {
  const { conversationPollDelay } = moduleFor("polling");
  assert.equal(conversationPollDelay(0, { cursor: 1000, running: true, hasMore: true }, "failed"), 1000);
  assert.equal(conversationPollDelay(1000, { cursor: 2000, running: false, hasMore: true }, "failed"), 1000);
  assert.equal(conversationPollDelay(2000, { cursor: 2001, running: false, hasMore: false }, "failed"), null);
});
