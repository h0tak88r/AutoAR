import { MutationObserver, QueryClient, QueryObserver } from "@tanstack/react-query";

import { writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";

import {
  beginProxyWrite,
  globalProxyMutationKey,
  keepProxyFields,
  proxyFieldsDiffer,
  proxyReadAfterSave,
  proxyRoute,
  proxyRouteKey,
  refreshProxyViews,
  retryProxyViews,
  takeProxyFields,
  viewsDisagree,
  watchProxyViews,
  withActiveFromSettings,
  withDeadline,
} from "./proxy-views.ts";
import assert from "node:assert/strict";
import test from "node:test";

const direct = { global_proxy: "", global_proxy_pool_entry: null };
const viaEntry = { global_proxy: "__masked__", global_proxy_pool_entry: { id: 2, label: "us-1" } };
const entry = (id, active) => ({ id, label: `e${id}`, active });

test("the active entry comes from the settings, not the list", () => {
  // The list says entry 1 is active (an older read); the settings say entry 2.
  const list = [entry(1, true), entry(2, false), entry(3, false)];
  assert.deepEqual(
    withActiveFromSettings(list, viaEntry).map((e) => [e.id, e.active]),
    [
      [1, false],
      [2, true],
      [3, false],
    ],
  );
  // Set by hand or direct: no entry is active.
  assert.deepEqual(
    withActiveFromSettings(list, direct).map((e) => e.active),
    [false, false, false],
  );
});

test("withActiveFromSettings keeps entries that already match", () => {
  const list = [entry(1, false), entry(2, true)];
  const out = withActiveFromSettings(list, viaEntry);
  assert.equal(out[0], list[0]);
  assert.equal(out[1], list[1]);
});

test("keepProxyFields keeps the cached proxy state over another save's response", () => {
  const cached = { ...viaEntry, proxy_check_url: "__masked__", proxy_check_url_set: true, workers: 3 };
  const saved = { ...direct, proxy_check_url: "", proxy_check_url_set: false, workers: 5 };
  assert.deepEqual(keepProxyFields(saved, cached), { ...cached, workers: 5 });
  assert.equal(keepProxyFields(saved, undefined), saved);
});

// Both views mounted, as on the settings page: refetchQueries only refetches
// queries with an active observer.
async function mountedViews(reads) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const observers = [
    new QueryObserver(client, { queryKey: queryKeys.settings(), queryFn: () => reads.settings() }),
    new QueryObserver(client, { queryKey: queryKeys.proxyPool(), queryFn: () => reads.pool() }),
  ];
  for (const o of observers) {
    o.subscribe(() => {
      // only keeps the query mounted
    });
  }
  await Promise.all(observers.map((o) => o.refetch()));
  return client;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("a refresh whose reads succeed leaves the route known with fresh data", async () => {
  const reads = { settings: async () => direct, pool: async () => [entry(2, false)] };
  const client = await mountedViews(reads);
  reads.settings = async () => viaEntry;
  reads.pool = async () => [entry(2, true)];
  assert.equal(await refreshProxyViews(client), "known");
  assert.equal(proxyRoute(client), "known");
  assert.deepEqual(client.getQueryData(queryKeys.settings()), viaEntry);
});

test("a failed read after a write makes the route unknown until a refresh succeeds", async () => {
  const reads = { settings: async () => direct, pool: async () => [entry(2, false)] };
  const client = await mountedViews(reads);
  // The write activated entry 2, then the settings read fails (e.g. a 503).
  reads.settings = async () => {
    throw new Error("503");
  };
  reads.pool = async () => [entry(2, true)];
  assert.equal(await refreshProxyViews(client), "unknown");
  assert.equal(proxyRoute(client), "unknown");
  // The cached settings still say direct: that is why the route is unknown.
  assert.deepEqual(client.getQueryData(queryKeys.settings()), direct);

  // The reverse: the pool read fails instead.
  reads.settings = async () => viaEntry;
  reads.pool = async () => {
    throw new Error("503");
  };
  assert.equal(await refreshProxyViews(client), "unknown");

  reads.pool = async () => [entry(2, true)];
  assert.equal(await refreshProxyViews(client), "known");
  assert.deepEqual(client.getQueryData(queryKeys.settings()), viaEntry);
});

test("an older refresh that fails after a newer one succeeded does not decide the state", async () => {
  const reads = { settings: async () => direct, pool: async () => [] };
  const client = await mountedViews(reads);
  reads.settings = async () => {
    await sleep(30);
    throw new Error("503");
  };
  const older = refreshProxyViews(client);
  await sleep(5);
  // The newer refresh cancels the older read and reads again successfully.
  reads.settings = async () => viaEntry;
  reads.pool = async () => [entry(2, true)];
  assert.equal(await refreshProxyViews(client), "known");
  await older;
  assert.equal(proxyRoute(client), "known");
});

test("another save that restarts the post-write read can't make a stale route known", async () => {
  const reads = { settings: async () => direct, pool: async () => [entry(2, false)] };
  const client = await mountedViews(reads);
  // The write activated entry 2; its follow-up settings read is slow.
  reads.settings = async () => {
    await sleep(30);
    return viaEntry;
  };
  reads.pool = async () => [entry(2, true)];
  const refreshing = refreshProxyViews(client);
  await sleep(5);
  // Another setting is saved meanwhile: writeQueryData cancels the read and
  // starts a replacement, which fails.
  reads.settings = async () => {
    throw new Error("503");
  };
  await writeQueryData(client, queryKeys.settings(), (s) => keepProxyFields({ ...direct, workers: 8 }, s));
  assert.equal(await refreshing, "unknown");
  assert.equal(proxyRoute(client), "unknown");
});

test("while unknown, a manual cache write does not restore the route", async () => {
  const reads = { settings: async () => direct, pool: async () => [] };
  const client = await mountedViews(reads);
  reads.settings = async () => {
    throw new Error("503");
  };
  assert.equal(await refreshProxyViews(client), "unknown");
  client.setQueryData(queryKeys.settings(), (s) => keepProxyFields({ ...viaEntry, workers: 8 }, s));
  assert.equal(proxyRoute(client), "unknown");
});

test("while unknown, fresh reads of both views from anywhere restore the route", async () => {
  const reads = { settings: async () => direct, pool: async () => [] };
  const client = await mountedViews(reads);
  reads.pool = async () => {
    throw new Error("503");
  };
  assert.equal(await refreshProxyViews(client), "unknown");
  reads.settings = async () => viaEntry;
  reads.pool = async () => [entry(2, true)];
  // A settings-only read (e.g. the settings toast's Retry) is not enough...
  await client.refetchQueries({ queryKey: queryKeys.settings(), exact: true });
  assert.equal(proxyRoute(client), "unknown");
  // ...the pool read too (e.g. the page mounted again) is.
  await client.refetchQueries({ queryKey: queryKeys.proxyPool(), exact: true });
  assert.equal(proxyRoute(client), "known");
});

test("a read that never answers ends the refresh as unknown at the deadline", async () => {
  const reads = { settings: async () => direct, pool: async () => [] };
  const client = await mountedViews(reads);
  reads.settings = () => new Promise(() => undefined);
  assert.equal(await refreshProxyViews(client, 30), "unknown");
});

test("a view read during a failed refresh still counts when the other read lands later", async () => {
  const reads = { settings: async () => direct, pool: async () => [] };
  const client = await mountedViews(reads);
  // The pool read succeeds within the refresh; the settings read fails.
  reads.settings = async () => {
    throw new Error("503");
  };
  reads.pool = async () => [entry(2, true)];
  assert.equal(await refreshProxyViews(client), "unknown");
  // A later settings read (e.g. one another save restarted) succeeds: both
  // views have now been read since the write, so the route is known.
  reads.settings = async () => viaEntry;
  await client.refetchQueries({ queryKey: queryKeys.settings(), exact: true });
  assert.equal(proxyRoute(client), "known");
});

test("while a proxy write is pending, reads do not restore the route", async () => {
  const reads = { settings: async () => direct, pool: async () => [] };
  const client = await mountedViews(reads);
  reads.settings = async () => {
    throw new Error("503");
  };
  assert.equal(await refreshProxyViews(client), "unknown");
  reads.settings = async () => direct;
  let finish;
  const write = new MutationObserver(client, {
    mutationKey: globalProxyMutationKey,
    mutationFn: () =>
      new Promise((r) => {
        finish = r;
      }),
  });
  const done = write.mutate();
  // These reads may predate the write's effect on the server.
  await client.refetchQueries({ queryKey: queryKeys.settings(), exact: true });
  await client.refetchQueries({ queryKey: queryKeys.proxyPool(), exact: true });
  assert.equal(proxyRoute(client), "unknown");
  finish();
  await done;
  // The write's own refresh (onSettled on the page) decides after it.
  assert.equal(await refreshProxyViews(client), "known");
});

test("a Retry that started before a proxy write does not decide the route", async () => {
  const reads = { settings: async () => direct, pool: async () => [] };
  const client = await mountedViews(reads);
  reads.settings = async () => {
    throw new Error("503");
  };
  assert.equal(await refreshProxyViews(client), "unknown");
  // Retry starts; its reads are slow and return the state from before the write.
  reads.settings = async () => {
    await sleep(30);
    return direct;
  };
  const retry = refreshProxyViews(client);
  await sleep(5);
  beginProxyWrite(client); // a manual save starts meanwhile
  await retry;
  assert.equal(proxyRoute(client), "unknown");
});

test("Refresh and Retry are refused while a proxy write is pending", async () => {
  const reads = { settings: async () => direct, pool: async () => [] };
  const client = await mountedViews(reads);
  reads.settings = async () => {
    throw new Error("503");
  };
  assert.equal(await refreshProxyViews(client), "unknown");
  reads.settings = async () => direct;
  let finish;
  const write = new MutationObserver(client, {
    mutationKey: globalProxyMutationKey,
    onMutate: () => beginProxyWrite(client),
    mutationFn: () =>
      new Promise((r) => {
        finish = r;
      }),
  });
  const done = write.mutate();
  await sleep(0);
  // A click right after the write started, before the button re-renders.
  assert.equal(retryProxyViews(client), null);
  assert.equal(proxyRoute(client), "unknown");
  finish();
  await done;
  assert.equal(await retryProxyViews(client), "known");
});

test("the settings and a list that names another active entry disagree", () => {
  // The server answers no active entry when its lookup fails.
  assert.equal(viewsDisagree(direct, [entry(2, true)]), true);
  assert.equal(viewsDisagree(viaEntry, [entry(2, false), entry(3, true)]), true);
  assert.equal(viewsDisagree(viaEntry, [entry(2, true)]), false);
  assert.equal(viewsDisagree(direct, [entry(2, false)]), false);
  // No data is no evidence.
  assert.equal(viewsDisagree(undefined, [entry(2, true)]), false);
  assert.equal(viewsDisagree(direct, undefined), false);
});

test("the route is unknown while the two views disagree and nothing is being read", async () => {
  const reads = { settings: async () => direct, pool: async () => [entry(2, true)] };
  const client = await mountedViews(reads);
  assert.equal(proxyRoute(client), "unknown");
  // Once they agree, it is known again without a refresh.
  reads.settings = async () => viaEntry;
  await client.refetchQueries({ queryKey: queryKeys.settings(), exact: true });
  assert.equal(proxyRoute(client), "known");
});

test("takeProxyFields copies only the proxy fields of a proxy save's response", () => {
  const cached = { ...direct, proxy_check_url: "", proxy_check_url_set: false, workers: 3 };
  const saved = { ...viaEntry, proxy_check_url: "__masked__", proxy_check_url_set: true, workers: 9 };
  assert.deepEqual(takeProxyFields(cached, saved), { ...saved, workers: 3 });
  assert.equal(takeProxyFields(undefined, saved), undefined);
  // A later unrelated save keeps them.
  assert.equal(keepProxyFields({ ...direct, workers: 4 }, takeProxyFields(cached, saved)).global_proxy, "__masked__");
});

test("withDeadline rejects a read that takes too long and passes a fast one through", async () => {
  let aborted = false;
  const hung = (signal) =>
    new Promise(() => {
      signal.addEventListener("abort", () => {
        aborted = true;
      });
    });
  await assert.rejects(withDeadline(hung, 10), /timed out/);
  // The late request is cancelled, not left running.
  assert.equal(aborted, true);
  assert.equal(await withDeadline(async () => 7, 1000), 7);
  await assert.rejects(
    withDeadline(async () => {
      throw new Error("503");
    }, 1000),
    /503/,
  );
});

test("a read in progress does not lift a disagreement between the views", async () => {
  const reads = { settings: async () => direct, pool: async () => [entry(2, true)] };
  const client = await mountedViews(reads);
  assert.equal(proxyRoute(client), "unknown");
  // Refresh starts reading; until the views agree, writes stay paused.
  reads.settings = async () => {
    await sleep(30);
    return viaEntry;
  };
  const refreshing = refreshProxyViews(client);
  await sleep(5);
  assert.equal(proxyRoute(client), "unknown");
  assert.equal(await refreshing, "known");
  assert.equal(proxyRoute(client), "known");
});

test("a disagreement holds until both views have been read again and agree", async () => {
  // As on the page: the views are watched from the first load.
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  watchProxyViews(client);
  const reads = { settings: async () => direct, pool: async () => [entry(2, true)] };
  for (const [queryKey, read] of [
    [queryKeys.settings(), () => reads.settings()],
    [queryKeys.proxyPool(), () => reads.pool()],
  ]) {
    const o = new QueryObserver(client, { queryKey, queryFn: read });
    o.subscribe(() => {
      // only keeps the query mounted
    });
    await o.refetch();
  }
  assert.equal(proxyRoute(client), "unknown");
  // Refresh: the settings read lands first and agrees with the cached list...
  reads.settings = async () => viaEntry;
  reads.pool = async () => {
    await sleep(30);
    return [entry(2, false), entry(3, true)];
  };
  const refreshing = refreshProxyViews(client);
  await sleep(10);
  assert.equal(proxyRoute(client), "unknown");
  // ...but the list read names another entry: still unknown, and Refresh says so.
  assert.equal(await refreshing, "unknown");
  assert.equal(proxyRoute(client), "unknown");
  // Both read again and agree: known.
  reads.pool = async () => [entry(2, true)];
  await client.refetchQueries({ queryKey: queryKeys.proxyPool(), exact: true });
  await client.refetchQueries({ queryKey: queryKeys.settings(), exact: true });
  assert.equal(proxyRoute(client), "known");
});

test("proxyFieldsDiffer compares only the proxy fields", () => {
  assert.equal(proxyFieldsDiffer({ ...direct, workers: 4 }, { ...direct, workers: 8 }), false);
  assert.equal(proxyFieldsDiffer(direct, viaEntry), true);
  assert.equal(proxyFieldsDiffer(viaEntry, { ...viaEntry, global_proxy_pool_entry: { id: 2, label: "us-1" } }), false);
  assert.equal(proxyFieldsDiffer(direct, undefined), false);
});

// As page.tsx applies a save of something else.
async function applySave(client, saved) {
  const reread = proxyReadAfterSave(client, saved, client.getQueryData(queryKeys.settings()));
  await writeQueryData(client, queryKeys.settings(), (old) => keepProxyFields(saved, old));
  reread?.();
  return reread !== null;
}

test("an unrelated save that names another proxy rereads both views", async () => {
  // Another session switched to direct routing; this page still caches entry 2.
  const reads = { settings: async () => viaEntry, pool: async () => [entry(2, true)] };
  const client = await mountedViews(reads);
  reads.settings = async () => {
    await sleep(20);
    return direct;
  };
  reads.pool = async () => [entry(2, false)];
  assert.equal(await applySave(client, { ...direct, workers: 4 }), true);
  // Until both reads agree, the cached route is in doubt.
  assert.equal(proxyRoute(client), "unknown");
  await sleep(50);
  assert.equal(client.getQueryData(queryKeys.settings()).global_proxy, "");
  assert.deepEqual(client.getQueryData(queryKeys.proxyPool()), [entry(2, false)]);
  assert.equal(proxyRoute(client), "known");
  // A response that agrees with the cache, with no refresh running, starts no read.
  assert.equal(await applySave(client, direct), false);
});

test("a second save during the reread does not mark the route unknown", async () => {
  const reads = { settings: async () => viaEntry, pool: async () => [entry(2, true)] };
  const client = await mountedViews(reads);
  reads.settings = async () => {
    await sleep(30);
    return direct;
  };
  reads.pool = async () => [entry(2, false)];
  // The stored route: the views may disagree for a moment while the reads
  // land one by one, which shows as unknown on purpose, but no refresh may
  // conclude unknown because a save cancelled its read.
  const seen = [];
  client.getQueryCache().subscribe(() => seen.push(client.getQueryData(proxyRouteKey) ?? "known"));
  void refreshProxyViews(client);
  await sleep(10);
  // The pool read is done, the settings read is in flight: a save that agrees
  // with the cache lands, and its cache write cancels that read.
  assert.equal(await applySave(client, { ...viaEntry, workers: 5 }), true);
  await sleep(60);
  assert.equal(seen.includes("unknown"), false);
  assert.equal(proxyRoute(client), "known");
  assert.equal(client.getQueryData(queryKeys.settings()).global_proxy, "");
});

test("while a proxy write is pending, a differing save response starts no reread", async () => {
  const reads = { settings: async () => viaEntry, pool: async () => [entry(2, true)] };
  const client = await mountedViews(reads);
  let finish;
  const write = new MutationObserver(client, {
    mutationKey: globalProxyMutationKey,
    mutationFn: () =>
      new Promise((r) => {
        finish = r;
      }),
  });
  const done = write.mutate();
  await sleep(5);
  // The response may predate the write; the write's own refresh decides.
  assert.equal(proxyReadAfterSave(client, direct, client.getQueryData(queryKeys.settings())), null);
  finish();
  await done;
});

test("a save that supersedes a write's refresh keeps the write lock until the route is decided", async () => {
  const reads = { settings: async () => direct, pool: async () => [entry(2, false)] };
  const client = await mountedViews(reads);
  reads.settings = async () => {
    await sleep(30);
    return viaEntry;
  };
  reads.pool = async () => {
    await sleep(30);
    return [entry(2, true)];
  };
  const write = new MutationObserver(client, {
    mutationKey: globalProxyMutationKey,
    mutationFn: async () => undefined,
    onMutate: () => beginProxyWrite(client),
    onSettled: () => refreshProxyViews(client),
  });
  const done = write.mutate();
  await sleep(10);
  // The write's refresh is reading; an unrelated save lands and supersedes it.
  assert.notEqual(await applySave(client, { ...viaEntry, workers: 4 }), false);
  await sleep(5);
  assert.equal(client.isMutating({ mutationKey: globalProxyMutationKey }), 1);
  await done;
  // The lock is released only once the replacement refresh has decided.
  assert.equal(client.getQueryData(queryKeys.settings()).global_proxy, "__masked__");
  assert.equal(proxyRoute(client), "known");
});

test("a run of saves can't hold the write lock past its refresh's deadline", async () => {
  const reads = { settings: async () => direct, pool: async () => [entry(2, false)] };
  const client = await mountedViews(reads);
  reads.settings = async () => {
    await sleep(40);
    return viaEntry;
  };
  reads.pool = async () => {
    await sleep(40);
    return [entry(2, true)];
  };
  const write = new MutationObserver(client, {
    mutationKey: globalProxyMutationKey,
    mutationFn: async () => undefined,
    onMutate: () => beginProxyWrite(client),
    onSettled: () => refreshProxyViews(client, 60),
  });
  const started = Date.now();
  let released = 0;
  let atRelease;
  const done = write.mutate().then(() => {
    released = Date.now() - started;
    // Released at the deadline with the reads still running: not known yet.
    atRelease = proxyRoute(client);
  });
  // A save every 15 ms keeps replacing the refresh.
  for (let i = 0; i < 14; i++) {
    await sleep(15);
    await applySave(client, { ...viaEntry, workers: i });
  }
  await done;
  assert.ok(released > 0 && released < 150, `the lock was held for ${released} ms`);
  assert.equal(atRelease, "unknown");
  await sleep(150);
  // The newest refresh, once the saves stop, decides.
  assert.equal(proxyRoute(client), "known");
});

test("an older refresh's deadline does not cancel a newer refresh's reads", async () => {
  const reads = { settings: async () => direct, pool: async () => [entry(2, false)] };
  const client = await mountedViews(reads);
  const held = [];
  const hold = (value) => () => new Promise((resolve) => held.push(() => resolve(value)));
  reads.settings = hold(viaEntry);
  reads.pool = hold([entry(2, true)]);
  // Started in the same turn: the older one is still waiting on the newer
  // one's reads when its own deadline passes.
  const older = refreshProxyViews(client, 30);
  const newer = refreshProxyViews(client, 5000);
  await sleep(60);
  assert.deepEqual(
    [queryKeys.settings(), queryKeys.proxyPool()].map((queryKey) => client.getQueryState(queryKey).fetchStatus),
    ["fetching", "fetching"],
  );
  for (const finish of held) finish();
  assert.equal(await newer, "known");
  await older;
  assert.equal(proxyRoute(client), "known");
});
