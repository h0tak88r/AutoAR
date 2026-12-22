import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";

const source = readFileSync(new URL("../src/lib/sse.ts", import.meta.url), "utf8");
const output = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ES2022, target: ts.ScriptTarget.ES2022 },
}).outputText;
const { SSEParser, SSEStream } = await import(`data:text/javascript,${encodeURIComponent(output)}`);

test("SSE parses chunked CRLF, named events, multiline data and cursors", () => {
  const events = [],
    cursors = [],
    retries = [];
  const parser = new SSEParser(
    "old",
    (e) => events.push(e),
    (id) => cursors.push(id),
    (delay) => retries.push(delay),
  );
  for (const chunk of [
    ":heartbeat\r",
    "\nevent: snapshot\r\nid: 7\r\ndata: first\r",
    "\ndata: 中文\r\n\r",
    "\nid: bad\0id\ndata: second\n\n",
    "id:\n\nretry: 250\nretry: nope\n\n",
    "data: incomplete",
  ])
    parser.feed(chunk);
  assert.deepEqual(
    events.map((e) => [e.type, e.data, e.lastEventId]),
    [
      ["snapshot", "first\n中文", "7"],
      ["message", "second", "7"],
    ],
  );
  assert.deepEqual(cursors, ["7", "7", "", ""]);
  assert.deepEqual(retries, [250]);
});

test("SSE sends headers, reconnects with the cursor and fresh token, then aborts", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const requests = [];
  let token = "first-secret";
  let secondBody;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    requests.push({ url, init });
    return new Response(
      new ReadableStream({
        start(controller) {
          if (requests.length === 1) {
            controller.enqueue(new TextEncoder().encode("retry: 100\nid: 42\ndata: first\n\n"));
            controller.close();
          } else secondBody = controller;
        },
      }),
      { headers: { "Content-Type": "text/event-stream; charset=utf-8" } },
    );
  });
  const stream = new SSEStream(
    "https://local.test/api/logs/stream?since=0",
    () => token,
    () => assert.fail("unauthorized"),
  );
  const received = [];
  stream.onmessage = (e) => received.push(e.data);
  await setImmediate();
  assert.deepEqual(received, ["first"]);
  assert.equal(requests[0].url, "https://local.test/api/logs/stream?since=0");
  assert.equal(requests[0].init.headers.Authorization, "Bearer first-secret");
  assert.equal(requests[0].init.redirect, "error");
  assert.equal(requests[0].init.credentials, "same-origin");
  token = "rotated-secret";
  t.mock.timers.tick(100);
  await setImmediate();
  assert.equal(requests.length, 2);
  assert.equal(requests[1].init.headers["Last-Event-ID"], "42");
  assert.equal(requests[1].init.headers.Authorization, "Bearer rotated-secret");
  stream.close();
  assert.equal(requests[1].init.signal.aborted, true);
  secondBody.close();
  await setImmediate();
  t.mock.timers.tick(60000);
  assert.equal(requests.length, 2);
});

test("401 stops retries and clears authentication once; 403 and 204 also stop", async (t) => {
  for (const status of [401, 403, 204]) {
    await t.test(String(status), async (t) => {
      t.mock.timers.enable({ apis: ["setTimeout"] });
      let requests = 0,
        unauthorized = 0,
        errors = 0;
      t.mock.method(globalThis, "fetch", async () => {
        requests++;
        return new Response(null, { status });
      });
      const stream = new SSEStream(
        "/api/logs/stream",
        () => "secret",
        () => unauthorized++,
      );
      stream.onerror = () => errors++;
      await setImmediate();
      t.mock.timers.tick(60000);
      assert.equal(requests, 1);
      assert.equal(unauthorized, status === 401 ? 1 : 0);
      assert.equal(errors, status === 204 ? 0 : 1);
      stream.close();
    });
  }
});

test("close in a message callback suppresses further buffered events", async (t) => {
  t.mock.method(
    globalThis,
    "fetch",
    async () => new Response("data: one\n\ndata: two\n\n", { headers: { "Content-Type": "text/event-stream" } }),
  );
  const stream = new SSEStream(
    "/api/logs/stream",
    () => "secret",
    () => assert.fail("unexpected authentication failure"),
  );
  const events = [];
  stream.onmessage = (e) => {
    events.push(e.data);
    stream.close();
  };
  await setImmediate();
  assert.deepEqual(events, ["one"]);
});

test("same-origin cookie authentication remains usable without a bearer token", async (t) => {
  let request;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    request = { url, init };
    return new Response("data: cookie stream\n\n", { headers: { "Content-Type": "text/event-stream" } });
  });
  const stream = new SSEStream(
    "/api/logs/stream",
    () => null,
    () => assert.fail("unauthorized"),
  );
  const events = [];
  stream.onmessage = (e) => {
    events.push(e.data);
    stream.close();
  };
  await setImmediate();
  assert.equal(request.url, "/api/logs/stream");
  assert.equal(request.init.credentials, "same-origin");
  assert.equal(request.init.headers.Authorization, undefined);
  assert.deepEqual(events, ["cookie stream"]);
});

test("streaming decoder handles a split UTF-8 character and ignores a BOM", async (t) => {
  const bytes = new TextEncoder().encode("\ufeffevent: snapshot\ndata: 中文\n\n");
  t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            for (const byte of bytes) controller.enqueue(new Uint8Array([byte]));
            controller.close();
          },
        }),
        { headers: { "Content-Type": "text/event-stream" } },
      ),
  );
  const stream = new SSEStream(
    "/api/side-questions/1/events",
    () => "secret",
    () => assert.fail("unexpected authentication failure"),
  );
  const events = [];
  stream.addEventListener("snapshot", (e) => {
    events.push(e.data);
    stream.close();
  });
  await setImmediate();
  assert.deepEqual(events, ["中文"]);
});

test("persistent errors wait before reconnecting and close cancels the retry", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let requests = 0;
  t.mock.method(globalThis, "fetch", async () => {
    requests++;
    throw new Error("network unavailable");
  });
  const stream = new SSEStream(
    "/api/logs/stream",
    () => "secret",
    () => assert.fail("unexpected authentication failure"),
  );
  await setImmediate();
  t.mock.timers.tick(2999);
  assert.equal(requests, 1);
  t.mock.timers.tick(1);
  await setImmediate();
  assert.equal(requests, 2);
  stream.close();
  t.mock.timers.tick(60000);
  assert.equal(requests, 2);
});
