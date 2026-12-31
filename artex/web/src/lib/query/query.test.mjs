import { QueryClient, QueryObserver } from "@tanstack/react-query";

import { createQueryClient, OPENED_RECORD, refreshQueries, writeQueryData } from "@/lib/query/client";
import { watchFreshRead } from "@/lib/query/fresh-read";

import assert from "node:assert/strict";
import test from "node:test";

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function fakeServer(initial) {
  const server = { value: initial, calls: 0, failures: 0 };
  server.queryFn = async () => {
    server.calls++;
    const value = server.value;
    const fail = server.failures > 0;
    if (fail) server.failures--;
    await sleep(20);
    if (fail) throw new Error("boom");
    return value;
  };
  return server;
}

function newClient() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } });
}

function observe(client, queryKey, queryFn) {
  const observer = new QueryObserver(client, { queryKey, queryFn });
  return observer.subscribe(() => undefined);
}

function track(client, queryKey, options) {
  const seen = { fresh: false, seen: false, failed: 0, retry: null, byKey: new Map() };
  const watch = watchFreshRead(
    client,
    queryKey,
    {
      onChange: (key, state) => {
        seen.fresh = state.fresh;
        seen.seen = state.seen;
        seen.byKey.set(JSON.stringify(key), state);
      },
      onFailed: (_key, _error, retry) => {
        seen.failed++;
        seen.retry = retry;
      },
    },
    options,
  );
  return { seen, watch };
}

test("createQueryClient keeps the app's defaults", () => {
  const { queries, mutations } = createQueryClient().getDefaultOptions();
  assert.equal(queries.retry, false);
  assert.equal(queries.refetchOnWindowFocus, false);
  assert.equal(queries.refetchOnReconnect, false);
  assert.equal(queries.networkMode, "always");
  assert.equal(mutations.retry, false);
  assert.equal(mutations.networkMode, "always");
});

test("a request started before the watch is replaced, not joined", async () => {
  const client = newClient();
  const key = ["cold"];
  const server = fakeServer("old");
  client.fetchQuery({ queryKey: key, queryFn: server.queryFn }).catch(() => undefined);
  await sleep(5);
  server.value = "new";
  const unsubscribe = observe(client, key, server.queryFn);
  const { seen, watch } = track(client, key);
  await sleep(80);
  assert.equal(client.getQueryData(key), "new");
  assert.equal(seen.fresh, true);
  assert.equal(server.calls, 2);
  watch.stop();
  unsubscribe();
});

test("a failed read is not fresh, and a successful retry is", async () => {
  const client = newClient();
  const key = ["failing"];
  client.setQueryData(key, "cached");
  const server = fakeServer("server");
  server.failures = 2;
  const unsubscribe = observe(client, key, server.queryFn);
  const { seen, watch } = track(client, key);
  await sleep(80);
  assert.equal(seen.fresh, false);
  assert.equal(seen.failed, 1);
  await seen.retry();
  await sleep(10);
  assert.equal(seen.fresh, true);
  watch.stop();
  unsubscribe();
});

test("a local cache write never counts as a fresh read", async () => {
  const client = newClient();
  const key = ["manual"];
  client.setQueryData(key, "cached");
  const server = fakeServer("server");
  server.failures = 2;
  const unsubscribe = observe(client, key, server.queryFn);
  const { seen, watch } = track(client, key);
  await sleep(80);
  client.setQueryData(key, "patched");
  await sleep(5);
  assert.equal(seen.fresh, false);
  watch.stop();
  unsubscribe();
});

test("a failed refetch after a fresh read makes the data stale again", async () => {
  const client = newClient();
  const key = ["drop"];
  const server = fakeServer("v1");
  const unsubscribe = observe(client, key, server.queryFn);
  const { seen, watch } = track(client, key);
  await sleep(80);
  assert.equal(seen.fresh, true);
  server.failures = 1;
  await client.refetchQueries({ queryKey: key });
  assert.equal(seen.fresh, false);
  assert.equal(client.getQueryData(key), "v1");
  watch.stop();
  unsubscribe();
});

test("stop() ends the watch", async () => {
  const client = newClient();
  const key = ["stopped"];
  const server = fakeServer("v1");
  server.failures = 2;
  const unsubscribe = observe(client, key, server.queryFn);
  const { seen, watch } = track(client, key);
  watch.stop();
  await sleep(80);
  await client.refetchQueries({ queryKey: key });
  assert.equal(seen.fresh, false);
  assert.equal(seen.failed, 0);
  unsubscribe();
});

test("writeQueryData restarts the read it cancelled", async () => {
  const client = newClient();
  const key = ["restart"];
  const server = fakeServer("server");
  client.setQueryData(key, "old");
  const unsubscribe = observe(client, key, server.queryFn);
  await sleep(5);
  await writeQueryData(client, key, "written");
  assert.equal(client.getQueryData(key), "written");
  await sleep(60);
  assert.equal(client.getQueryData(key), "server");
  unsubscribe();
});

test("writeQueryData with restart: false keeps the write", async () => {
  const client = newClient();
  const key = ["optimistic"];
  const server = fakeServer("server");
  client.setQueryData(key, "old");
  const unsubscribe = observe(client, key, server.queryFn);
  await sleep(5);
  await writeQueryData(client, key, "optimistic", { restart: false });
  await sleep(60);
  assert.equal(client.getQueryData(key), "optimistic");
  unsubscribe();
});

test("refreshQueries replaces an in-flight read with a new one", async () => {
  const client = newClient();
  const key = ["refresh"];
  const server = fakeServer("old");
  const unsubscribe = observe(client, key, server.queryFn);
  await sleep(5);
  server.value = "new";
  await refreshQueries(client, { queryKey: key });
  assert.equal(client.getQueryData(key), "new");
  assert.equal(server.calls, 2);
  unsubscribe();
});

test("seen stays true after a later failure; fresh does not", async () => {
  const client = newClient();
  const key = ["seen"];
  const server = fakeServer("v1");
  const unsubscribe = observe(client, key, server.queryFn);
  const { seen, watch } = track(client, key);
  await sleep(80);
  server.failures = 1;
  await client.refetchQueries({ queryKey: key });
  assert.equal(seen.fresh, false);
  assert.equal(seen.seen, true);
  watch.stop();
  unsubscribe();
});

test("a prefix watch tracks each key on its own", async () => {
  const client = newClient();
  const ok = fakeServer("a");
  const bad = fakeServer("b");
  bad.failures = 2;
  const unsubscribeA = observe(client, ["vis", 1], ok.queryFn);
  const unsubscribeB = observe(client, ["vis", 2], bad.queryFn);
  const { seen, watch } = track(client, ["vis"], { exact: false });
  await sleep(80);
  assert.deepEqual(seen.byKey.get(JSON.stringify(["vis", 1])), { fresh: true, seen: true });
  assert.deepEqual(seen.byKey.get(JSON.stringify(["vis", 2])), { fresh: false, seen: false });
  await seen.retry();
  await sleep(10);
  assert.deepEqual(seen.byKey.get(JSON.stringify(["vis", 2])), { fresh: true, seen: true });
  watch.stop();
  unsubscribeA();
  unsubscribeB();
});

test("revisiting a cached key is not fresh until its new read lands, also after a failure and retry", async () => {
  const client = newClient();
  const companyB = ["findingStats", "b"];
  client.setQueryData(companyB, { vulnclasses: ["xss"] });
  const server = fakeServer({ vulnclasses: ["xss", "sqli"] });
  const unsubscribe = observe(client, companyB, server.queryFn);
  server.failures = 1;
  const { seen, watch } = track(client, companyB);
  assert.deepEqual(client.getQueryData(companyB), { vulnclasses: ["xss"] });
  assert.equal(seen.fresh, false);
  await sleep(60);
  assert.equal(seen.failed, 1);
  assert.equal(seen.fresh, false);
  assert.deepEqual(client.getQueryData(companyB), { vulnclasses: ["xss"] });
  const retried = seen.retry();
  assert.equal(seen.fresh, false);
  await retried;
  assert.equal(seen.fresh, true);
  assert.deepEqual(client.getQueryData(companyB), { vulnclasses: ["xss", "sqli"] });
  watch.stop();
  unsubscribe();
});

test("reopening a cached record whose read now answers 404 drops the old body and shows the error", async () => {
  const client = createQueryClient();
  let gone = false;
  const queryFn = async () => {
    await sleep(5);
    if (gone) throw Object.assign(new Error("not found"), { status: 404 });
    return { id: "a", body: "old" };
  };
  const options = { queryKey: ["traffic-exchange", "a"], queryFn, gcTime: 0, ...OPENED_RECORD };

  const opened = new QueryObserver(client, options);
  const close = opened.subscribe(() => undefined);
  await sleep(30);
  assert.equal(opened.getCurrentResult().data?.body, "old");
  close();

  gone = true;
  const reopened = new QueryObserver(client, options);
  const stop = reopened.subscribe(() => undefined);
  await sleep(30);
  const result = reopened.getCurrentResult();
  assert.equal(result.data, undefined);
  assert.equal(result.error?.status, 404);
  stop();
});
