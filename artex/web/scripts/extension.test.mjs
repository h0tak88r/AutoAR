import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const file = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../extension/background.js");
const source = fs.readFileSync(file, "utf8");
const nothing = async () => undefined;

// worker runs the extension's background.js on a pretended Chrome whose open tab shows url.
function worker(url, reply = { ok: true }) {
  const on = {};
  const listener = (name) => ({
    addListener: (fn) => {
      on[name] = fn;
    },
  });
  const batches = [];
  const chrome = {
    action: { setBadgeText: nothing, setBadgeBackgroundColor: nothing },
    debugger: {
      attach: nothing,
      detach: nothing,
      sendCommand: async (_, method) => (method === "Network.getResponseBody" ? { body: "text" } : {}),
      onEvent: listener("event"),
      onDetach: listener("detach"),
    },
    runtime: { onMessage: listener("message") },
    storage: {
      local: { get: async () => ({ serverUrl: "https://autoar.example.com/hunt", token: "synthetic" }) },
      session: { set: nothing },
    },
    tabs: { query: async () => [{ id: 7, url }] },
  };
  const fetch = async (to, init) => {
    assert.equal(to, "https://autoar.example.com/hunt/api/traffic/ingest");
    const { exchanges } = JSON.parse(init.body);
    batches.push(exchanges.map((e) => e.url));
    return { status: 200, text: async () => "", json: async () => ({ ingested: exchanges.length }), ...reply };
  };
  vm.runInNewContext(source, { chrome, fetch, URL });
  let last = 0;
  return {
    batches,
    send: (type) => new Promise((done) => on.message({ type }, null, done)),
    closeTab: () => on.detach({ tabId: 7 }),
    // browse makes the tab ask for urls, and all answers end in the same moment.
    browse: (urls) => {
      const ids = urls.map(() => String(++last));
      const event = (method, params) => on.event({ tabId: 7 }, method, params);
      urls.forEach((u, i) => {
        event("Network.requestWillBeSent", { requestId: ids[i], request: { method: "GET", url: u } });
        event("Network.responseReceived", { requestId: ids[i], response: { status: 200, headers: {} } });
      });
      for (const requestId of ids) event("Network.loadingFinished", { requestId });
    },
  };
}
const pages = (n) => Array.from({ length: n }, (_, i) => `https://app.example.com/${i}`);
const settle = () => new Promise((done) => setTimeout(done, 20));

test("ARTEX itself is not recorded: its requests carry the sign-in", async () => {
  const own = worker("https://autoar.example.com/hunts/function/traffic/");
  assert.equal((await own.send("start")).ok, false);
  const state = await own.send("getState");
  assert.equal(state.capturing, false);
  assert.match(state.lastError, /This tab is ARTEX itself/);

  const w = worker("https://app.example.com/");
  assert.equal((await w.send("start")).ok, true);
  w.browse(["https://app.example.com/a", "https://autoar.example.com/api/auth/token", "https://app.example.com/b"]);
  await settle();
  await w.send("stop");
  assert.deepEqual(w.batches, [["https://app.example.com/a", "https://app.example.com/b"]]);
});

test("many answers at once arrive once each, without an empty batch", async () => {
  const w = worker("https://app.example.com/");
  await w.send("start");
  w.browse(pages(34));
  await settle();
  await w.send("stop");
  assert.deepEqual(w.batches.flat().sort(), pages(34).sort());
  assert.ok(w.batches.every((b) => b.length > 0 && b.length <= 10));
  assert.equal((await w.send("getState")).lastError, "");
});

test("Stop, or closing the tab, sends all that waits", async () => {
  for (const end of ["stop", "closeTab"]) {
    const reply = { ok: false, status: 502 };
    const w = worker("https://app.example.com/", reply);
    await w.send("start");
    w.browse(pages(25));
    await settle();
    assert.equal((await w.send("getState")).queued, 25);
    reply.ok = true;
    w.batches.length = 0;
    await (end === "stop" ? w.send("stop") : w.closeTab());
    assert.deepEqual(w.batches.flat().sort(), pages(25).sort(), end);
    assert.equal((await w.send("getState")).queued, 0, end);
  }
});
