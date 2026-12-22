// The background worker captures network activity through the Chrome
// debugger API. Run: node --test "extension/test/*.test.mjs"
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

function load({ body = "", base64Encoded = false } = {}) {
  const listeners = {};
  const posted = [];
  const commands = [];
  const store = { serverUrl: "http://artex.local", token: "t" };
  const chrome = {
    storage: {
      session: { set: async () => {} },
      local: { get: async () => store },
    },
    tabs: { query: async () => [{ id: 7 }] },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (_t, method) => {
        commands.push(method);
        return method === "Network.getResponseBody" ? { body, base64Encoded } : {};
      },
      onEvent: { addListener: (fn) => (listeners.event = fn) },
      onDetach: { addListener: (fn) => (listeners.detach = fn) },
    },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    runtime: { onMessage: { addListener: (fn) => (listeners.message = fn) } },
  };
  const fetch = async (_url, init) => {
    posted.push(...JSON.parse(init.body).exchanges);
    return { ok: true, json: async () => ({ ingested: 1, failed: 0 }) };
  };
  const ctx = vm.createContext({ chrome, fetch, console, Map, JSON, Promise });
  vm.runInContext(readFileSync(new URL("../background.js", import.meta.url), "utf8"), ctx);
  const send = (msg) => new Promise((resolve) => listeners.message(msg, {}, resolve));
  return { listeners, posted, send, commands };
}

test("a login POST answered with 302 is captured, not overwritten by the redirect target", async () => {
  const { listeners, posted, send } = load();
  assert.equal((await send({ type: "start" })).ok, true);
  const ev = (m, p) => listeners.event({ tabId: 7 }, m, p);

  // POST /login -> 302 Location: /home (CDP keeps requestId "1" across the redirect).
  ev("Network.requestWillBeSent", {
    requestId: "1",
    request: { method: "POST", url: "https://app.example/login", headers: {}, postData: "user=a&pass=b" },
  });
  ev("Network.requestWillBeSent", {
    requestId: "1",
    redirectResponse: { status: 302, headers: { Location: "/home" } },
    request: { method: "GET", url: "https://app.example/home", headers: {} },
  });
  ev("Network.responseReceived", { requestId: "1", response: { status: 200, headers: { "content-type": "text/html" } } });
  ev("Network.loadingFinished", { requestId: "1" });
  await new Promise((r) => setTimeout(r, 20));
  await send({ type: "stop" });

  const login = posted.find((e) => e.method === "POST" && e.url === "https://app.example/login");
  assert.ok(login, "the POST /login -> 302 exchange was never captured");
  assert.equal(login.status, 302);
  assert.equal(login.requestBody, "user=a&pass=b");
  assert.equal(login.responseHeaders.location, "/home");
  assert.equal(login.responseBody, "");
  const home = posted.find((e) => e.method === "GET" && e.url === "https://app.example/home");
  assert.equal(home.status, 200);
});

test("each hop of a redirect chain is captured and only the final body is fetched", async () => {
  const { listeners, posted, send, commands } = load({ body: "<html>ok</html>" });
  assert.equal((await send({ type: "start" })).ok, true);
  const ev = (m, p) => listeners.event({ tabId: 7 }, m, p);

  ev("Network.requestWillBeSent", {
    requestId: "2",
    request: { method: "POST", url: "https://app.example/login", headers: {}, postData: "user=a" },
  });
  ev("Network.requestWillBeSent", {
    requestId: "2",
    redirectResponse: { status: 302, headers: { Location: "/step" } },
    request: { method: "GET", url: "https://app.example/step", headers: {} },
  });
  ev("Network.requestWillBeSent", {
    requestId: "2",
    redirectResponse: { status: 301, headers: { Location: "/home" } },
    request: { method: "GET", url: "https://app.example/home", headers: {} },
  });
  ev("Network.responseReceived", { requestId: "2", response: { status: 200, headers: { "content-type": "text/html" } } });
  ev("Network.loadingFinished", { requestId: "2" });
  await new Promise((r) => setTimeout(r, 20));
  await send({ type: "stop" });

  assert.deepEqual(
    posted.map((e) => `${e.method} ${e.url} ${e.status}`),
    [
      "POST https://app.example/login 302",
      "GET https://app.example/step 301",
      "GET https://app.example/home 200",
    ]
  );
  assert.deepEqual(posted.map((e) => e.responseBody), ["", "", "<html>ok</html>"]);
  assert.equal(commands.filter((m) => m === "Network.getResponseBody").length, 1);
});

test("a redirectResponse without a pending request does not queue an exchange", async () => {
  const { listeners, posted, send } = load();
  assert.equal((await send({ type: "start" })).ok, true);
  const ev = (m, p) => listeners.event({ tabId: 7 }, m, p);

  ev("Network.requestWillBeSent", {
    requestId: "3",
    redirectResponse: { status: 302, headers: { Location: "/home" } },
    request: { method: "GET", url: "https://app.example/home", headers: {} },
  });
  ev("Network.responseReceived", { requestId: "3", response: { status: 200, headers: {} } });
  ev("Network.loadingFinished", { requestId: "3" });
  await new Promise((r) => setTimeout(r, 20));
  await send({ type: "stop" });

  assert.deepEqual(posted.map((e) => `${e.method} ${e.url} ${e.status}`), [
    "GET https://app.example/home 200",
  ]);
});

test("a request without a redirect keeps its response body", async () => {
  const { listeners, posted, send } = load({ body: '{"ok":true}' });
  assert.equal((await send({ type: "start" })).ok, true);
  const ev = (m, p) => listeners.event({ tabId: 7 }, m, p);

  ev("Network.requestWillBeSent", {
    requestId: "4",
    request: { method: "GET", url: "https://app.example/api", headers: {} },
  });
  ev("Network.responseReceived", {
    requestId: "4",
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  ev("Network.loadingFinished", { requestId: "4" });
  await new Promise((r) => setTimeout(r, 20));
  await send({ type: "stop" });

  assert.equal(posted.length, 1);
  assert.equal(posted[0].url, "https://app.example/api");
  assert.equal(posted[0].status, 200);
  assert.equal(posted[0].responseBody, '{"ok":true}');
});

test("repeated response headers are joined with a comma, on a redirect hop and on the final response", async () => {
  const { listeners, posted, send } = load();
  assert.equal((await send({ type: "start" })).ok, true);
  const ev = (m, p) => listeners.event({ tabId: 7 }, m, p);

  ev("Network.requestWillBeSent", {
    requestId: "5",
    request: { method: "POST", url: "https://app.example/login", headers: {}, postData: "user=a" },
  });
  ev("Network.requestWillBeSent", {
    requestId: "5",
    redirectResponse: { status: 302, headers: { Location: "/home", "X-Trace": "one\ntwo" } },
    request: { method: "GET", url: "https://app.example/home", headers: {} },
  });
  ev("Network.responseReceived", { requestId: "5", response: { status: 200, headers: { "X-Trace": "three\nfour" } } });
  ev("Network.loadingFinished", { requestId: "5" });
  await new Promise((r) => setTimeout(r, 20));
  await send({ type: "stop" });

  assert.deepEqual(posted.map((e) => e.responseHeaders["x-trace"]), ["one, two", "three, four"]);
});
