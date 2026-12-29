import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

function createHarness({
  serverUrl = "http://127.0.0.1:8787",
  token = "artex-panel-jwt-secret",
  allowedHosts = "",
  redactHeaders = false,
  syncSession = undefined,
  tabs = [{ id: 10, url: "https://app.example.com/dashboard", incognito: false }],
  activeTabIndex = 0,
  cookies = [],
  rejectPartitionKey = false,
  withCookies = true,
  withWebRequest = true,
  withAbortController = true,
  withSessionGet = true,
  withTabsGet = false,
  sessionStore = null,
  localStore = null,
  rejectExtraHeaders = false,
  attachFailCount = 0,
  onAttach = null,
  onSendCommand = null,
  onGetAllCookieStores = null,
  onFetch = null,
  timerWrap = null,
} = {}) {
  const listeners = {
    webRequest: {},
  };
  const ingestCalls = [];
  const postedExchanges = [];
  const sessionPosts = [];
  const sessionDeletes = [];
  const allFetches = [];
  const attachCalls = [];
  const detachCalls = [];
  const sessionStorageWrites = [];
  const localStorageWrites = [];
  const badgeHistory = [];
  const store = localStore || { serverUrl, token, allowedHosts, redactHeaders };
  if (!localStore && syncSession !== undefined) store.syncSession = syncSession;
  const sessionBacking = sessionStore || {};

  let currentActiveTab = tabs[activeTabIndex] || tabs[0];
  let remainingAttachFails = attachFailCount;
  const cookieJar = Array.isArray(cookies) ? cookies : [];

  function matchesCookieDomainQuery(cookieDomain, queryDomain) {
    const cd = String(cookieDomain || "").replace(/^\.+/, "").toLowerCase();
    const qd = String(queryDomain || "").replace(/^\.+/, "").toLowerCase();
    return cd === qd || cd.endsWith("." + qd);
  }

  const sessionApi = {
    set: async (data) => {
      const snap = JSON.parse(JSON.stringify(data));
      Object.assign(sessionBacking, snap);
      sessionStorageWrites.push(snap);
    },
  };
  if (withSessionGet) {
    sessionApi.get = async (keys) => {
      if (keys == null) return JSON.parse(JSON.stringify(sessionBacking));
      const keyList = Array.isArray(keys) ? keys : [keys];
      const out = {};
      for (const k of keyList) {
        if (Object.prototype.hasOwnProperty.call(sessionBacking, k)) {
          out[k] = JSON.parse(JSON.stringify(sessionBacking[k]));
        }
      }
      return out;
    };
  }

  const tabsApi = {
    query: async () => (currentActiveTab ? [currentActiveTab] : []),
    onUpdated: { addListener: (fn) => (listeners.tabUpdated = fn) },
    onRemoved: { addListener: (fn) => (listeners.tabRemoved = fn) },
  };
  if (withTabsGet) {
    tabsApi.get = async (tabId) => {
      const found = tabs.find((t) => t && t.id === tabId);
      if (!found) throw new Error(`No tab with id: ${tabId}`);
      return { ...found };
    };
  }

  const chrome = {
    storage: {
      session: sessionApi,
      local: {
        get: async () => ({ ...store }),
        set: async (data) => {
          localStorageWrites.push(JSON.parse(JSON.stringify(data)));
          Object.assign(store, data);
        },
      },
    },
    tabs: tabsApi,
    debugger: {
      attach: async (target, version) => {
        attachCalls.push({ target, version });
        if (onAttach) {
          await onAttach(target, version);
        }
        if (remainingAttachFails > 0) {
          remainingAttachFails--;
          throw new Error("Another debugger is already attached to the tab with id");
        }
      },
      detach: async (target) => {
        detachCalls.push({ target });
      },
      sendCommand: async (target, method, params) => {
        if (onSendCommand) {
          const custom = await onSendCommand(target, method, params);
          if (custom !== undefined) return custom;
        }
        return method === "Network.getResponseBody" ? { body: '{"cdp":true}', base64Encoded: false } : {};
      },
      onEvent: { addListener: (fn) => (listeners.debuggerEvent = fn) },
      onDetach: { addListener: (fn) => (listeners.debuggerDetach = fn) },
    },
    action: {
      setBadgeText(v) {
        badgeHistory.push(v.text);
      },
      setBadgeBackgroundColor() {},
    },
    runtime: {
      onMessage: { addListener: (fn) => (listeners.message = fn) },
    },
  };

  if (withCookies) {
    chrome.cookies = {
      getAll: async (details) => {
        if (rejectPartitionKey && details && Object.prototype.hasOwnProperty.call(details, "partitionKey")) {
          throw new Error("Unexpected property: partitionKey");
        }
        return cookieJar
          .filter((c) => {
            if (details.storeId != null && String(c.storeId ?? "0") !== String(details.storeId)) return false;
            if (details.domain && !matchesCookieDomainQuery(c.domain, details.domain)) return false;
            return true;
          })
          .map((c) => ({ ...c }));
      },
      onChanged: { addListener: (fn) => (listeners.cookieChanged = fn) },
    };
    if (onGetAllCookieStores) {
      chrome.cookies.getAllCookieStores = onGetAllCookieStores;
    }
  }

  if (withWebRequest) {
    const mkEvent = (name) => ({
      addListener: (fn, _filter, extraSpec) => {
        if (rejectExtraHeaders && Array.isArray(extraSpec) && extraSpec.includes("extraHeaders")) {
          throw new Error("extraHeaders not supported");
        }
        listeners.webRequest[name] = fn;
      },
    });
    chrome.webRequest = {
      onBeforeRequest: mkEvent("onBeforeRequest"),
      onBeforeSendHeaders: mkEvent("onBeforeSendHeaders"),
      onBeforeRedirect: mkEvent("onBeforeRedirect"),
      onHeadersReceived: mkEvent("onHeadersReceived"),
      onCompleted: mkEvent("onCompleted"),
      onErrorOccurred: mkEvent("onErrorOccurred"),
    };
  }

  const defaultFetch = async (url, init = {}) => {
    const method = (init.method || "GET").toUpperCase();
    const parsedBody = init.body ? JSON.parse(init.body) : null;
    allFetches.push({ url, method, headers: init.headers || {}, body: parsedBody, signal: init.signal });

    if (url.endsWith("/api/traffic/ingest")) {
      ingestCalls.push({ url, headers: init.headers || {}, body: parsedBody });
      postedExchanges.push(...parsedBody.exchanges);
      return {
        ok: true,
        status: 200,
        json: async () => ({ ingested: parsedBody.exchanges.length, failed: 0 }),
        text: async () => "",
      };
    }

    if (url.endsWith("/api/traffic/sessions") && method === "POST") {
      sessionPosts.push({ url, headers: init.headers || {}, body: parsedBody, signal: init.signal });
      const tokenHeaders = [...new Set((parsedBody.tokens || []).map((t) => t.name))];
      return {
        ok: true,
        status: 200,
        json: async () => ({
          session: {
            label: parsedBody.label,
            jar: parsedBody.jar,
            sites: parsedBody.sites,
            cookie_count: (parsedBody.cookies || []).length,
            token_headers: tokenHeaders,
            updated_at: "2026-12-29T00:00:00Z",
          },
        }),
        text: async () => "",
      };
    }

    if (url.includes("/api/traffic/sessions/") && method === "DELETE") {
      sessionDeletes.push({ url, headers: init.headers || {}, signal: init.signal });
      return {
        ok: true,
        status: 200,
        json: async () => ({ deleted: true }),
        text: async () => "",
      };
    }

    return { ok: false, status: 404, text: async () => "not found", json: async () => ({}) };
  };

  const fetch = async (url, init = {}) => {
    if (onFetch) {
      const custom = await onFetch(url, init, defaultFetch);
      if (custom !== undefined) return custom;
    }
    return defaultFetch(url, init);
  };

  const vmGlobals = {
    chrome,
    fetch,
    console,
    Map,
    Set,
    URL,
    JSON,
    Promise,
    setTimeout: timerWrap ? timerWrap(setTimeout) : setTimeout,
    clearTimeout,
    TextDecoder,
    Date,
    Math,
  };
  if (withAbortController && typeof AbortController === "function") {
    vmGlobals.AbortController = AbortController;
  }
  const ctx = vm.createContext(vmGlobals);
  vm.runInContext(readFileSync(new URL("../background.js", import.meta.url), "utf8"), ctx);

  const send = (msg) => new Promise((resolve) => listeners.message(msg, {}, resolve));
  const cdpEvent = (tabId, method, params) => listeners.debuggerEvent({ tabId }, method, params);
  const setActiveTab = (tab) => {
    currentActiveTab = tab;
  };
  const emitCookieChange = (cookie, removed = false, cause = "explicit") => {
    if (removed) {
      const idx = cookieJar.findIndex(
        (c) => c.name === cookie.name && c.domain === cookie.domain && String(c.storeId ?? "0") === String(cookie.storeId ?? "0")
      );
      if (idx >= 0) cookieJar.splice(idx, 1);
    } else {
      const idx = cookieJar.findIndex(
        (c) => c.name === cookie.name && c.domain === cookie.domain && String(c.storeId ?? "0") === String(cookie.storeId ?? "0")
      );
      if (idx >= 0) cookieJar[idx] = { ...cookie };
      else cookieJar.push({ ...cookie });
    }
    listeners.cookieChanged({ removed, cookie: { ...cookie }, cause });
  };

  return {
    store,
    sessionStore: sessionBacking,
    cookieJar,
    listeners,
    ingestCalls,
    postedExchanges,
    sessionPosts,
    sessionDeletes,
    allFetches,
    attachCalls,
    detachCalls,
    sessionStorageWrites,
    localStorageWrites,
    badgeHistory,
    send,
    cdpEvent,
    setActiveTab,
    emitCookieChange,
  };
}

function emitCdpSimple(cdpEvent, tabId, id, method, url, reqHeaders = {}, respHeaders = {}) {
  cdpEvent(tabId, "Network.requestWillBeSent", {
    requestId: id,
    request: { method, url, headers: reqHeaders, postData: "" },
  });
  cdpEvent(tabId, "Network.responseReceived", {
    requestId: id,
    response: { status: 200, headers: { "content-type": "application/json", ...respHeaders } },
  });
  cdpEvent(tabId, "Network.loadingFinished", { requestId: id });
}

test("simultaneous normal (storeId 0, account_a) and incognito (storeId 1, account_b) capture and live session sync", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/admin", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/profile", incognito: true };
  const h = createHarness({
    allowedHosts: "app.example.com, *.api.example.com",
    tabs: [normalTab, incogTab],
    cookies: [
      {
        name: "sid",
        value: "normal-admin-session",
        domain: ".example.com",
        path: "/",
        secure: true,
        httpOnly: true,
        hostOnly: false,
        expirationDate: 1900000000.9,
        storeId: "0",
      },
      {
        name: "sid",
        value: "incognito-user-session",
        domain: ".example.com",
        path: "/",
        secure: true,
        httpOnly: true,
        hostOnly: false,
        expirationDate: 1900000000.2,
        storeId: "1",
      },
      {
        name: "api_pref",
        value: "v1-only",
        domain: "v1.api.example.com",
        path: "/v1",
        secure: true,
        httpOnly: false,
        hostOnly: true,
        storeId: "1",
      },
    ],
  });

  // Start normal jar (defaults to account_a, storeId "0").
  h.setActiveTab(normalTab);
  const startA = await h.send({ type: "start" });
  assert.equal(startA.ok, true);
  assert.equal(startA.jar, "normal");
  assert.equal(startA.label, "account_a");
  assert.equal(startA.mode, "debugger");

  // Start incognito jar simultaneously (defaults to account_b, storeId "1").
  h.setActiveTab(incogTab);
  const startB = await h.send({ type: "start" });
  assert.equal(startB.ok, true);
  assert.equal(startB.jar, "incognito");
  assert.equal(startB.label, "account_b");
  assert.equal(startB.mode, "debugger");

  // Verify exact server API contract on both initial session pushes.
  assert.equal(h.sessionPosts.length, 2);
  assert.equal(h.sessionPosts[0].url, "http://127.0.0.1:8787/api/traffic/sessions");
  assert.equal(h.sessionPosts[0].headers.Authorization, "Bearer artex-panel-jwt-secret");
  assert.deepEqual(h.sessionPosts[0].body, {
    label: "account_a",
    jar: "normal",
    sites: ["app.example.com", "*.api.example.com"],
    cookies: [
      {
        name: "sid",
        value: "normal-admin-session",
        domain: ".example.com",
        path: "/",
        secure: true,
        httpOnly: true,
        hostOnly: false,
        expires: 1900000000,
      },
    ],
    tokens: [],
  });
  assert.deepEqual(h.sessionPosts[1].body, {
    label: "account_b",
    jar: "incognito",
    sites: ["app.example.com", "*.api.example.com"],
    cookies: [
      {
        name: "sid",
        value: "incognito-user-session",
        domain: ".example.com",
        path: "/",
        secure: true,
        httpOnly: true,
        hostOnly: false,
        expires: 1900000000,
      },
      {
        name: "api_pref",
        value: "v1-only",
        domain: "v1.api.example.com",
        path: "/v1",
        secure: true,
        httpOnly: false,
        hostOnly: true,
        expires: 0,
      },
    ],
    tokens: [],
  });

  // Both jars show active in getState and badge indicates 2x.
  const state = await h.send({ type: "getState", jar: "incognito" });
  assert.equal(state.jars.normal.capturing, true);
  assert.equal(state.jars.normal.label, "account_a");
  assert.equal(state.jars.normal.syncedCookieCount, 1);
  assert.equal(state.jars.incognito.capturing, true);
  assert.equal(state.jars.incognito.label, "account_b");
  assert.equal(state.jars.incognito.syncedCookieCount, 2);
  assert.equal(h.badgeHistory.at(-1), "2x");

  // Emit traffic on both tabs simultaneously.
  emitCdpSimple(h.cdpEvent, 10, "a1", "GET", "https://app.example.com/api/admin/users");
  emitCdpSimple(h.cdpEvent, 20, "b1", "GET", "https://v1.api.example.com/me");

  // Stop only normal jar; incognito must remain active!
  await h.send({ type: "stop", jar: "normal" });
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/account_a");
  const afterNormalStop = await h.send({ type: "getState", jar: "incognito" });
  assert.equal(afterNormalStop.jars.normal.capturing, false);
  assert.equal(afterNormalStop.jars.incognito.capturing, true);
  assert.equal(h.badgeHistory.at(-1), "REC");

  // Stop incognito jar.
  await h.send({ type: "stop", jar: "incognito" });
  assert.equal(h.sessionDeletes.length, 2);
  assert.equal(h.sessionDeletes[1].url, "http://127.0.0.1:8787/api/traffic/sessions/account_b");
  assert.deepEqual(
    h.postedExchanges.map((e) => e.url),
    ["https://app.example.com/api/admin/users", "https://v1.api.example.com/me"]
  );
  assert.equal(h.badgeHistory.at(-1), "");

  // Raw cookie values must NEVER be persisted to chrome.storage.local or chrome.storage.session.
  assert.equal(h.localStorageWrites.length, 0);
  const dumpedSessionStorage = JSON.stringify(h.sessionStorageWrites);
  assert.equal(dumpedSessionStorage.includes("normal-admin-session"), false);
  assert.equal(dumpedSessionStorage.includes("incognito-user-session"), false);
});

test("label validation rejects reserved, malformed, and colliding labels across jars", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/", incognito: true };
  const h = createHarness({ tabs: [normalTab, incogTab] });

  for (const bad of ["anon", "ANON", "signed_out", "Signed-Out", "bad label", "admin@corp", "a".repeat(25)]) {
    h.setActiveTab(normalTab);
    const res = await h.send({ type: "start", label: bad });
    assert.equal(res.ok, false, `expected label "${bad}" to be rejected`);
  }

  h.setActiveTab(normalTab);
  assert.equal((await h.send({ type: "start", label: "admin_1" })).ok, true);

  // Colliding label (case-insensitive) on incognito jar is refused.
  h.setActiveTab(incogTab);
  const collide = await h.send({ type: "start", label: "ADMIN_1" });
  assert.equal(collide.ok, false);
  assert.match(collide.error, /already active/i);

  // Distinct label succeeds.
  assert.equal((await h.send({ type: "start", label: "customer-2" })).ok, true);
  await h.send({ type: "stop", jar: "normal" });
  await h.send({ type: "stop", jar: "incognito" });
});

test("partitioned cookie filtering, panel origin exclusion, extension JWT exclusion, and partitionKey fallback", async () => {
  const h = createHarness({
    serverUrl: "https://artex.corp",
    token: "artex-super-secret-jwt",
    allowedHosts: "app.corp, *.svc.corp",
    rejectPartitionKey: true, // exercises older Chromium fallback to { domain, storeId }
    tabs: [{ id: 10, url: "https://app.corp/home", incognito: false }],
    cookies: [
      // Kept: exact host match
      { name: "app_sid", value: "valid-1", domain: "app.corp", path: "/", hostOnly: true, storeId: "0" },
      // Kept: partitioned cookie with in-scope topLevelSite
      {
        name: "part_ok",
        value: "valid-part",
        domain: "api.svc.corp",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://app.corp" },
        storeId: "0",
      },
      // Dropped: partitioned cookie with out-of-scope topLevelSite
      {
        name: "part_bad",
        value: "leak-part",
        domain: "api.svc.corp",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://tracker.unrelated.example" },
        storeId: "0",
      },
      // Dropped: partitioned cookie whose topLevelSite is the ARTEX panel origin
      {
        name: "part_panel",
        value: "panel-part",
        domain: "app.corp",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://artex.corp" },
        storeId: "0",
      },
      // Dropped: cookie belonging to the ARTEX panel host
      { name: "panel_sid", value: "panel-cookie", domain: "artex.corp", path: "/", hostOnly: true, storeId: "0" },
      // Dropped: cookie carrying the extension's own ARTEX JWT
      { name: "artex_token", value: "artex-super-secret-jwt", domain: "app.corp", path: "/", hostOnly: true, storeId: "0" },
      // Dropped: out-of-scope sibling host
      { name: "other_sid", value: "other-val", domain: "other.corp", path: "/", hostOnly: true, storeId: "0" },
      // Dropped: expired cookie
      { name: "old_sid", value: "expired", domain: "app.corp", path: "/", hostOnly: true, expirationDate: 1000, storeId: "0" },
    ],
  });

  const started = await h.send({ type: "start" });
  assert.equal(started.ok, true);
  assert.equal(h.sessionPosts.length, 1);
  assert.deepEqual(
    h.sessionPosts[0].body.cookies.map((c) => c.name).sort(),
    ["app_sid", "part_ok"]
  );

  // Request carrying the extension's own JWT must NOT populate synced tokens.
  emitCdpSimple(h.cdpEvent, 10, "t1", "GET", "https://app.corp/leak", {
    Authorization: "Bearer artex-super-secret-jwt",
    "X-CSRF-Token": "should-not-stick-with-panel-jwt",
  });
  await new Promise((r) => setTimeout(r, 450));
  assert.equal(h.sessionPosts.length, 1, "extension JWT request must never trigger token sync");

  await h.send({ type: "stop" });
});

test("token header capture and debounced chrome.cookies.onChanged re-sync isolated per jar", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/", incognito: true };
  const h = createHarness({
    tabs: [normalTab, incogTab],
    cookies: [
      { name: "sid", value: "a-v1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "sid", value: "b-v1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "1" },
    ],
  });

  h.setActiveTab(normalTab);
  await h.send({ type: "start", label: "alice" });
  h.setActiveTab(incogTab);
  await h.send({ type: "start", label: "bob" });
  assert.equal(h.sessionPosts.length, 2);

  // Observe token headers on normal tab (Authorization, X-CSRF-Token, regex-matched X-Session-Token; Cookie & X-Custom excluded).
  emitCdpSimple(h.cdpEvent, 10, "req1", "POST", "https://app.example.com/api/orders", {
    Authorization: "Bearer alice-jwt-1",
    "X-CSRF-Token": "csrf-aaa",
    "X-Session-Token": "sess-111",
    Cookie: "sid=a-v1",
    "X-Custom-Header": "ignored",
  });

  // Rapid cookie rotation in normal storeId "0" + unrelated out-of-scope cookie change within debounce window.
  h.emitCookieChange(
    { name: "sid", value: "a-v2", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
    false
  );
  h.emitCookieChange(
    { name: "track", value: "nope", domain: "unrelated.example", path: "/", hostOnly: true, storeId: "0" },
    false
  );

  // Wait past the 400ms debounce window; rapid updates must coalesce into a single POST for alice (and ZERO for bob).
  await new Promise((r) => setTimeout(r, 500));
  assert.equal(h.sessionPosts.length, 3);
  const latest = h.sessionPosts[2].body;
  assert.equal(latest.label, "alice");
  assert.equal(latest.jar, "normal");
  assert.deepEqual(
    latest.cookies.map((c) => `${c.name}=${c.value}`),
    ["sid=a-v2"]
  );
  assert.deepEqual(
    latest.tokens.map((t) => `${t.host}|${t.name}|${t.value}`).sort(),
    [
      "app.example.com|Authorization|Bearer alice-jwt-1",
      "app.example.com|X-CSRF-Token|csrf-aaa",
      "app.example.com|X-Session-Token|sess-111",
    ]
  );

  // Ensure token values never leak into chrome.storage.session.
  const dumpedSessionStorage = JSON.stringify(h.sessionStorageWrites);
  assert.equal(dumpedSessionStorage.includes("alice-jwt-1"), false);
  assert.equal(dumpedSessionStorage.includes("csrf-aaa"), false);

  await h.send({ type: "stop", jar: "normal" });
  await h.send({ type: "stop", jar: "incognito" });
});

test("redactHeaders redacts /api/traffic/ingest while still syncing live cookies and tokens to RAM-only /api/traffic/sessions", async () => {
  const h = createHarness({
    redactHeaders: true,
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "live-cookie-val", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  await h.send({ type: "start" });
  assert.equal(h.sessionPosts.length, 1);
  assert.equal(h.sessionPosts[0].body.cookies[0].value, "live-cookie-val");

  // CDP request with Authorization + Cookie + X-CSRF-Token in ExtraInfo.
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "r1",
    request: { method: "POST", url: "https://app.example.com/api/transfer", headers: { "X-CSRF-Token": "live-csrf-42" } },
  });
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "r1",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "r1",
    headers: { Authorization: "Bearer live-user-jwt", Cookie: "sid=live-cookie-val", "X-CSRF-Token": "live-csrf-42" },
  });
  h.cdpEvent(10, "Network.responseReceivedExtraInfo", {
    requestId: "r1",
    headers: { "set-cookie": "sid=rotated-cookie; HttpOnly" },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "r1" });

  await new Promise((r) => setTimeout(r, 500));
  await h.send({ type: "stop" });

  // Recorded traffic sent to /api/traffic/ingest is redacted.
  assert.equal(h.postedExchanges.length, 1);
  assert.equal(h.postedExchanges[0].requestHeaders.Authorization, "[REDACTED]");
  assert.equal(h.postedExchanges[0].requestHeaders.Cookie, "[REDACTED]");
  assert.equal(h.postedExchanges[0].responseHeaders["set-cookie"], "[REDACTED]");

  // Live RAM-only session vault STILL received unredacted live credentials.
  const lastSync = h.sessionPosts.at(-1).body;
  assert.equal(lastSync.cookies[0].value, "live-cookie-val");
  assert.deepEqual(
    lastSync.tokens.map((t) => `${t.name}=${t.value}`).sort(),
    ["Authorization=Bearer live-user-jwt", "X-CSRF-Token=live-csrf-42"]
  );
});

test("stop and disconnectSession revoke server session via DELETE and wipe in-memory tokens", async () => {
  const h = createHarness({
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "live-1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  await h.send({ type: "start", label: "qa_tester" });
  emitCdpSimple(h.cdpEvent, 10, "1", "GET", "https://app.example.com/me", {
    Authorization: "Bearer temp-tok",
  });
  await new Promise((r) => setTimeout(r, 450));
  assert.equal(h.sessionPosts.length, 2);

  // disconnectSession revokes live session without stopping traffic capture.
  const disc = await h.send({ type: "disconnectSession" });
  assert.equal(disc.ok, true);
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/qa_tester");
  assert.equal(h.sessionDeletes[0].headers.Authorization, "Bearer artex-panel-jwt-secret");

  const stMid = await h.send({ type: "getState" });
  assert.equal(stMid.capturing, true);
  assert.equal(stMid.syncSession, false);
  assert.equal(stMid.sessionSynced, false);
  assert.equal(stMid.syncedCookieCount, 0);

  // Cookie changes after disconnectSession do NOT trigger any sync.
  h.emitCookieChange(
    { name: "sid", value: "live-2", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
    false
  );
  await new Promise((r) => setTimeout(r, 450));
  assert.equal(h.sessionPosts.length, 2);

  // Restart fresh capture and verify stop also revokes and clears tokens.
  await h.send({ type: "stop" });
  await h.send({ type: "start", label: "qa_tester" });
  assert.equal(h.sessionPosts.length, 3);
  assert.deepEqual(h.sessionPosts[2].body.tokens, [], "tokens from prior session must be wiped");

  // Downgrading serverUrl to plain remote http blocks active sync fail-closed, while
  // stop still revokes ONLY against the validated pinned capture server (never attacker.example).
  h.store.serverUrl = "http://attacker.example:8787";
  const downgradedSync = await h.send({ type: "syncNow" });
  assert.equal(downgradedSync.ok, false);
  assert.match(downgradedSync.error, /Plain http:\/\//);
  assert.equal(h.sessionPosts.length, 3, "must not sync while serverUrl is downgraded to remote http");

  await h.send({ type: "stop" });
  assert.equal(h.sessionDeletes.length, 2, "stop must still revoke against the validated pinned server");
  assert.equal(h.sessionDeletes[1].url, "http://127.0.0.1:8787/api/traffic/sessions/qa_tester");
  assert.equal(h.sessionDeletes[1].headers.Authorization, "Bearer artex-panel-jwt-secret");
  assert.equal(
    h.allFetches.some((f) => f.url.includes("attacker.example")),
    false,
    "must not send DELETE or Bearer token over plain http to non-loopback host"
  );
});

test("chrome.debugger.attach failure errors without webRequest, and falls back + upgrades cleanly when webRequest is available", async () => {
  // Without chrome.webRequest: exact legacy error behavior.
  const noWr = createHarness({
    withCookies: false,
    withWebRequest: false,
    attachFailCount: 1,
  });
  const failRes = await noWr.send({ type: "start" });
  assert.equal(failRes.ok, false);
  assert.match(failRes.error, /^attach failed:/);

  // With chrome.webRequest: falls back cleanly, captures traffic & tokens, and upgrades on tab complete.
  const h = createHarness({
    redactHeaders: true,
    withCookies: true,
    withWebRequest: true,
    rejectExtraHeaders: true, // exercises fallback registration without extraHeaders
    attachFailCount: 1, // first attach fails, second (upgrade) succeeds
    cookies: [{ name: "sid", value: "wr-cookie", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  const started = await h.send({ type: "start", label: "sso_user" });
  assert.equal(started.ok, true);
  assert.equal(started.mode, "webRequest");
  assert.equal(h.badgeHistory.at(-1), "WR");
  assert.equal(h.sessionPosts.length, 1);

  // In-scope webRequest exchange is captured (without response body), redacted on ingest, live on session sync.
  h.listeners.webRequest.onBeforeRequest({
    requestId: "wr-1",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/login",
    requestBody: { formData: { user: ["alice"] } },
  });
  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-1",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/login",
    requestHeaders: [
      { name: "Authorization", value: "Bearer wr-live-jwt" },
      { name: "Cookie", value: "sid=wr-cookie" },
      { name: "X-CSRF-Token", value: "wr-csrf-9" },
    ],
  });
  h.listeners.webRequest.onCompleted({
    requestId: "wr-1",
    tabId: 10,
    statusCode: 200,
    responseHeaders: [
      { name: "Content-Type", value: "application/json" },
      { name: "Set-Cookie", value: "sid=wr-cookie-2; HttpOnly" },
    ],
  });

  // Out-of-scope, panel origin, and extension-token requests in webRequest mode are dropped.
  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-out",
    tabId: 10,
    method: "GET",
    url: "https://sso.unrelated.example/callback",
    requestHeaders: [{ name: "Authorization", value: "Bearer sso-secret" }],
  });
  h.listeners.webRequest.onCompleted({ requestId: "wr-out", tabId: 10, statusCode: 200, responseHeaders: [] });

  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-panel",
    tabId: 10,
    method: "GET",
    url: "http://127.0.0.1:8787/api/tasks",
    requestHeaders: [],
  });
  h.listeners.webRequest.onCompleted({ requestId: "wr-panel", tabId: 10, statusCode: 200, responseHeaders: [] });

  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-jwt",
    tabId: 10,
    method: "GET",
    url: "https://app.example.com/leak",
    requestHeaders: [{ name: "Authorization", value: "Bearer artex-panel-jwt-secret" }],
  });
  h.listeners.webRequest.onCompleted({ requestId: "wr-jwt", tabId: 10, statusCode: 200, responseHeaders: [] });

  // Wait for debounced token sync in webRequest mode.
  await new Promise((r) => setTimeout(r, 450));
  assert.equal(h.sessionPosts.length, 2);
  assert.deepEqual(
    h.sessionPosts[1].body.tokens.map((t) => `${t.name}=${t.value}`).sort(),
    ["Authorization=Bearer wr-live-jwt", "X-CSRF-Token=wr-csrf-9"]
  );

  // Tab navigation completes -> upgrades cleanly to debugger mode without losing queued exchange or session state!
  h.listeners.tabUpdated(10, { status: "complete" });
  await new Promise((r) => setTimeout(r, 30));
  const upgradedState = await h.send({ type: "getState" });
  assert.equal(upgradedState.mode, "debugger");
  assert.equal(upgradedState.queued, 1, "queued webRequest exchange must survive upgrade");
  assert.equal(upgradedState.sessionSynced, true);
  assert.equal(h.badgeHistory.at(-1), "REC");

  // Subsequent exchange is captured via CDP with full response body!
  emitCdpSimple(h.cdpEvent, 10, "cdp-after", "GET", "https://app.example.com/api/data");
  await h.send({ type: "stop" });

  assert.equal(h.postedExchanges.length, 2);
  assert.equal(h.postedExchanges[0].url, "https://app.example.com/api/login");
  assert.equal(h.postedExchanges[0].requestBody, "user=alice");
  assert.equal(h.postedExchanges[0].responseBody, "");
  assert.equal(h.postedExchanges[0].requestHeaders.Authorization, "[REDACTED]");
  assert.equal(h.postedExchanges[0].requestHeaders.Cookie, "[REDACTED]");
  assert.equal(h.postedExchanges[0].responseHeaders["set-cookie"], "[REDACTED]");
  assert.equal(h.postedExchanges[1].url, "https://app.example.com/api/data");
  assert.equal(h.postedExchanges[1].responseBody, '{"cdp":true}');
});

test("in-memory live token map is capped at 200 entries and debugger detach revokes synced session", async () => {
  const h = createHarness({
    allowedHosts: "*.example.com",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: ".example.com", path: "/", hostOnly: false, storeId: "0" }],
  });

  await h.send({ type: "start", label: "cap_test" });
  for (let i = 0; i < 215; i++) {
    emitCdpSimple(h.cdpEvent, 10, `tok-${i}`, "GET", `https://svc${i}.example.com/api`, {
      Authorization: `Bearer tok-${i}`,
    });
  }
  await new Promise((r) => setTimeout(r, 30));
  await h.send({ type: "syncNow" });
  const latest = h.sessionPosts.at(-1).body;
  assert.equal(latest.tokens.length, 200);
  assert.equal(latest.tokens[0].value, "Bearer tok-15");
  assert.equal(latest.tokens[199].value, "Bearer tok-214");

  // Unexpected debugger detach revokes the live server session and clears sync state.
  h.listeners.debuggerDetach({ tabId: 10 });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/cap_test");
  const st = await h.send({ type: "getState" });
  assert.equal(st.capturing, false);
  assert.equal(st.sessionSynced, false);
  assert.equal(st.syncedCookieCount, 0);
});

test("start rejects an explicit msg.jar that does not match the active tab window", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/normal", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/incognito", incognito: true };
  const h = createHarness({
    tabs: [normalTab, incogTab],
    cookies: [
      { name: "sid", value: "incog-secret", domain: "app.example.com", path: "/", hostOnly: true, storeId: "1" },
    ],
  });

  // Active tab is Incognito, explicit jar is "normal" -> must reject before attach/sync.
  h.setActiveTab(incogTab);
  const res1 = await h.send({ type: "start", jar: "normal", label: "account_a" });
  assert.equal(res1.ok, false);
  assert.equal(res1.error, "Requested jar does not match the active tab window.");
  assert.equal(h.attachCalls.length, 0);
  assert.equal(h.sessionPosts.length, 0);

  // Active tab is Normal, explicit jar is "incognito" -> must reject before attach/sync.
  h.setActiveTab(normalTab);
  const res2 = await h.send({ type: "start", jar: "incognito", label: "account_b" });
  assert.equal(res2.ok, false);
  assert.equal(res2.error, "Requested jar does not match the active tab window.");
  assert.equal(h.attachCalls.length, 0);
  assert.equal(h.sessionPosts.length, 0);

  // Matching jar succeeds.
  const res3 = await h.send({ type: "start", jar: "normal", label: "account_a" });
  assert.equal(res3.ok, true);
  assert.equal(res3.jar, "normal");
  await h.send({ type: "stop", jar: "normal" });
});

test("concurrent starts reserve ownership synchronously across jars and release on failure", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/a", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/b", incognito: true };
  let releaseAttach = null;
  let attachGate = new Promise((r) => {
    releaseAttach = r;
  });

  const h = createHarness({
    tabs: [normalTab, incogTab],
    withWebRequest: false,
    onAttach: async () => {
      await attachGate;
    },
  });

  // Kick off Normal start ("same") and wait until it enters chrome.debugger.attach.
  h.setActiveTab(normalTab);
  const pNormal1 = h.send({ type: "start", label: "same" });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(h.attachCalls.length, 1);

  // Concurrent duplicate start on Normal jar must be rejected immediately (no second attach).
  const dupNormal = await h.send({ type: "start", label: "other" });
  assert.equal(dupNormal.ok, false);
  assert.match(dupNormal.error, /already in progress/i);
  assert.equal(h.attachCalls.length, 1);

  // Concurrent start on Incognito jar with normalized colliding label "SAME" must be rejected immediately.
  h.setActiveTab(incogTab);
  const collideIncog = await h.send({ type: "start", label: "SAME" });
  assert.equal(collideIncog.ok, false);
  assert.match(collideIncog.error, /already active/i);
  assert.equal(h.attachCalls.length, 1);

  // Release Normal attach -> Normal start succeeds cleanly.
  releaseAttach();
  const rNormal1 = await pNormal1;
  assert.equal(rNormal1.ok, true);
  assert.equal(rNormal1.label, "same");
  await h.send({ type: "stop", jar: "normal" });

  // Verify reservation is released on failure (attach fails with webRequest disabled).
  const failHarness = createHarness({
    tabs: [normalTab, incogTab],
    withWebRequest: false,
    attachFailCount: 1,
  });
  failHarness.setActiveTab(normalTab);
  const failed = await failHarness.send({ type: "start", label: "retry_lbl" });
  assert.equal(failed.ok, false);
  assert.match(failed.error, /^attach failed:/);

  // Immediately retrying on Incognito with the same label succeeds because reservation was released.
  failHarness.setActiveTab(incogTab);
  const retryOk = await failHarness.send({ type: "start", label: "RETRY_LBL" });
  assert.equal(retryOk.ok, true);
  assert.equal(retryOk.jar, "incognito");
  await failHarness.send({ type: "stop", jar: "incognito" });

  // Stop called while start is awaiting debugger.attach cancels startup, detaches, and releases reservation.
  let releaseCancelAttach = null;
  const cancelAttachGate = new Promise((r) => {
    releaseCancelAttach = r;
  });
  let blockOnce = true;
  const cancelH = createHarness({
    tabs: [normalTab],
    onAttach: async () => {
      if (blockOnce) {
        blockOnce = false;
        await cancelAttachGate;
      }
    },
  });
  cancelH.setActiveTab(normalTab);
  const pCancelStart = cancelH.send({ type: "start", label: "cancel_me" });
  await new Promise((r) => setTimeout(r, 15));
  const stopDuringStart = await cancelH.send({ type: "stop" });
  assert.equal(stopDuringStart.ok, true);
  releaseCancelAttach();
  const cancelStartRes = await pCancelStart;
  assert.equal(cancelStartRes.ok, false);
  assert.match(cancelStartRes.error, /cancelled/i);
  assert.equal(cancelH.detachCalls.length, 1, "cancelled start must detach its newly attached debugger");
  assert.equal((await cancelH.send({ type: "getState" })).capturing, false);
  // Subsequent start succeeds because cancelled reservation was released in finally.
  assert.equal((await cancelH.send({ type: "start", label: "cancel_me" })).ok, true);
  await cancelH.send({ type: "stop" });
});

test("cross-jar label reuse waits for prior sync and revocation so stale POST/DELETE never clobbers new session", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/a", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/b", incognito: true };
  const timeline = [];
  let releaseDelete = null;
  const deleteGate = new Promise((r) => {
    releaseDelete = r;
  });
  let stallSecondPost = true;
  let postCount = 0;

  const h = createHarness({
    tabs: [normalTab, incogTab],
    cookies: [
      { name: "sid", value: "normal-v1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "sid", value: "incog-v1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "1" },
    ],
    onFetch: async (url, init, defaultFetch) => {
      const method = (init.method || "GET").toUpperCase();
      if (url.endsWith("/api/traffic/sessions") && method === "POST") {
        postCount++;
        const body = JSON.parse(init.body);
        if (postCount === 2 && stallSecondPost) {
          stallSecondPost = false;
          timeline.push(`POST-start:${body.jar}:${body.label}`);
          return new Promise((_resolve, reject) => {
            if (init.signal) {
              init.signal.addEventListener("abort", () => {
                timeline.push(`POST-aborted:${body.jar}:${body.label}`);
                reject(new Error("aborted"));
              });
            }
          });
        }
        const res = await defaultFetch(url, init);
        timeline.push(`POST-done:${body.jar}:${body.label}`);
        return res;
      }
      if (url.includes("/api/traffic/sessions/") && method === "DELETE") {
        timeline.push(`DELETE-start:${url.split("/").at(-1)}`);
        await deleteGate;
        const res = await defaultFetch(url, init);
        timeline.push(`DELETE-done:${url.split("/").at(-1)}`);
        return res;
      }
      return undefined;
    },
  });

  // Start Normal with "shared".
  h.setActiveTab(normalTab);
  assert.equal((await h.send({ type: "start", label: "shared" })).ok, true);

  // Trigger a slow/stalled sync POST on Normal.
  const slowSync = h.send({ type: "syncNow", jar: "normal" });
  await new Promise((r) => setTimeout(r, 15));

  // Detach Normal while POST is in-flight: revokeSession aborts POST and starts slow DELETE.
  h.listeners.debuggerDetach({ tabId: 10 });
  await slowSync;
  await new Promise((r) => setTimeout(r, 15));

  // Immediately try to reuse "SHARED" on Incognito BEFORE Normal's DELETE finishes.
  h.setActiveTab(incogTab);
  const incogStartPromise = h.send({ type: "start", label: "SHARED" });
  await new Promise((r) => setTimeout(r, 20));

  // While Incognito is waiting on prior revocation, its POST must NOT have fired yet,
  // and Normal trying to grab "shared" back must be rejected by Incognito's reservation.
  assert.equal(timeline.includes("POST-done:incognito:SHARED"), false);
  h.setActiveTab(normalTab);
  const blockedNormal = await h.send({ type: "start", label: "shared" });
  assert.equal(blockedNormal.ok, false);
  assert.match(blockedNormal.error, /already active/i);

  // Release Normal's DELETE -> Normal's DELETE finishes strictly BEFORE Incognito's POST!
  releaseDelete();
  const incogStarted = await incogStartPromise;
  assert.equal(incogStarted.ok, true);
  assert.equal(incogStarted.jar, "incognito");

  const delDoneIdx = timeline.indexOf("DELETE-done:shared");
  const incogPostIdx = timeline.indexOf("POST-done:incognito:SHARED");
  assert.ok(delDoneIdx >= 0, `expected DELETE-done:shared in ${JSON.stringify(timeline)}`);
  assert.ok(incogPostIdx > delDoneIdx, `expected Incognito POST after DELETE: ${JSON.stringify(timeline)}`);
  assert.ok(timeline.includes("POST-aborted:normal:shared"), `expected stale Normal POST to be aborted: ${JSON.stringify(timeline)}`);

  const st = await h.send({ type: "getState", jar: "incognito" });
  assert.equal(st.capturing, true);
  assert.equal(st.sessionSynced, true);
  assert.equal(st.label, "SHARED");

  // Stop Incognito cleanly (deleteGate is already resolved).
  await h.send({ type: "stop", jar: "incognito" });
});

test("stalled server POST and DELETE are bounded by abortable timeouts without blocking stop", async () => {
  const scheduledTimeouts = [];
  const scaledTimers = (realSetTimeout) => (fn, ms) => {
    scheduledTimeouts.push(ms);
    return realSetTimeout(fn, ms >= 1000 ? 35 : ms);
  };

  let stallPost = true;
  let stallDelete = true;
  let lastPostSignal = null;
  let lastDeleteSignal = null;

  const h = createHarness({
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    timerWrap: scaledTimers,
    onFetch: async (url, init) => {
      const method = (init.method || "GET").toUpperCase();
      if (url.endsWith("/api/traffic/sessions") && method === "POST" && stallPost) {
        lastPostSignal = init.signal;
        return new Promise(() => {}); // permanently stalled server
      }
      if (url.includes("/api/traffic/sessions/") && method === "DELETE" && stallDelete) {
        lastDeleteSignal = init.signal;
        return new Promise(() => {}); // permanently stalled server
      }
      return undefined;
    },
  });

  // Initial start hits stalled POST -> bounded by SESSION_SYNC_TIMEOUT_MS (5000ms) and records lastSyncError.
  const started = await h.send({ type: "start", label: "stall_user" });
  assert.equal(started.ok, true);
  assert.ok(scheduledTimeouts.includes(5000), `expected 5000ms POST timeout in ${JSON.stringify(scheduledTimeouts)}`);
  assert.ok(lastPostSignal && lastPostSignal.aborted, "stalled POST AbortController must be aborted on timeout");
  const stErr = await h.send({ type: "getState" });
  assert.match(stErr.lastSyncError, /timed out/i);

  // Trigger a new stalled POST, then immediately call stop while DELETE also stalls.
  emitCdpSimple(h.cdpEvent, 10, "t1", "GET", "https://app.example.com/me", { Authorization: "Bearer live-tok" });
  await new Promise((r) => setTimeout(r, 15));
  const syncPromise = h.send({ type: "syncNow" });
  await new Promise((r) => setTimeout(r, 5));
  const postSigBeforeStop = lastPostSignal;

  const stopRes = await h.send({ type: "stop" });
  await syncPromise;
  assert.equal(stopRes.ok, true);
  assert.ok(postSigBeforeStop && postSigBeforeStop.aborted, "stop must immediately abort in-flight sync POST");
  assert.ok(scheduledTimeouts.includes(3000), `expected 3000ms DELETE timeout in ${JSON.stringify(scheduledTimeouts)}`);
  assert.ok(lastDeleteSignal && lastDeleteSignal.aborted, "stalled DELETE AbortController must be aborted on timeout");

  // Local stop state MUST be finalized even though both POST and DELETE stalled.
  const stAfter = await h.send({ type: "getState" });
  assert.equal(stAfter.capturing, false);
  assert.equal(stAfter.mode, "idle");
  assert.equal(stAfter.sessionSynced, false);
  assert.equal(h.detachCalls.length, 1);

  // Restart with working server to confirm in-memory tokens were wiped.
  stallPost = false;
  stallDelete = false;
  await h.send({ type: "start", label: "stall_user" });
  assert.deepEqual(h.sessionPosts.at(-1).body.tokens, []);
  await h.send({ type: "stop" });

  // Also verify bounded timeout works cleanly in minimal VM mocks without AbortController.
  const noAbort = createHarness({
    withAbortController: false,
    timerWrap: scaledTimers,
    cookies: [{ name: "sid", value: "s2", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    onFetch: async (url, init) => {
      if (url.includes("/api/traffic/sessions")) return new Promise(() => {});
      return undefined;
    },
  });
  await noAbort.send({ type: "start", label: "no_abort" });
  const noAbortStop = await noAbort.send({ type: "stop" });
  assert.equal(noAbortStop.ok, true);
  assert.equal((await noAbort.send({ type: "getState" })).capturing, false);
});

test("unscoped stop, flushNow, and disconnectSession target sole active incognito capture from a normal tab", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/normal", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/incog", incognito: true };
  const h = createHarness({
    tabs: [normalTab, incogTab],
    cookies: [
      { name: "sid", value: "incog-1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "1" },
    ],
  });

  // Start ONLY incognito capture.
  h.setActiveTab(incogTab);
  assert.equal((await h.send({ type: "start" })).ok, true);
  emitCdpSimple(h.cdpEvent, 20, "inc1", "GET", "https://app.example.com/api/incog");
  await new Promise((r) => setTimeout(r, 15));

  // Switch active tab to Normal window, then send unscoped flushNow / disconnectSession / stop.
  h.setActiveTab(normalTab);
  const flushed = await h.send({ type: "flushNow" });
  assert.equal(flushed.jar, "incognito");
  assert.deepEqual(h.postedExchanges.map((e) => e.url), ["https://app.example.com/api/incog"]);

  const disc = await h.send({ type: "disconnectSession" });
  assert.equal(disc.ok, true);
  assert.equal(disc.jar, "incognito");
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/account_b");

  const stopped = await h.send({ type: "stop" });
  assert.equal(stopped.ok, true);
  assert.equal(stopped.jar, "incognito");
  const st = await h.send({ type: "getState", jar: "incognito" });
  assert.equal(st.capturing, false);

  // When BOTH jars are active, unscoped stop uses the active tab's jar.
  h.setActiveTab(normalTab);
  assert.equal((await h.send({ type: "start" })).ok, true);
  h.setActiveTab(incogTab);
  assert.equal((await h.send({ type: "start" })).ok, true);
  h.setActiveTab(normalTab);
  const stopNormal = await h.send({ type: "stop" });
  assert.equal(stopNormal.jar, "normal");
  const stBoth = await h.send({ type: "getState", jar: "incognito" });
  assert.equal(stBoth.jars.normal.capturing, false);
  assert.equal(stBoth.jars.incognito.capturing, true);
  await h.send({ type: "stop" }); // now sole active is incognito -> stops incognito!
  assert.equal((await h.send({ type: "getState", jar: "incognito" })).capturing, false);
});

test("disconnectSession during await res.json() does not restore stale sessionSynced state", async () => {
  let holdNextJson = false;
  let resolveJson = null;
  const h = createHarness({
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "c1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    onFetch: async (url, init, defaultFetch) => {
      if (url.endsWith("/api/traffic/sessions") && (init.method || "").toUpperCase() === "POST" && holdNextJson) {
        holdNextJson = false;
        return {
          ok: true,
          status: 200,
          json: () =>
            new Promise((resolve) => {
              resolveJson = resolve;
            }),
          text: async () => "",
        };
      }
      return defaultFetch(url, init);
    },
  });

  await h.send({ type: "start", label: "race_json" });
  holdNextJson = true;
  const syncP = h.send({ type: "syncNow" });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(typeof resolveJson, "function", "expected syncNow to be suspended in await res.json()");

  // Disconnect while syncNow is suspended inside await res.json().
  const discP = h.send({ type: "disconnectSession" });
  await new Promise((r) => setTimeout(r, 10));

  // Resolve res.json() with stale synced metadata; post-res.json() check must ignore it!
  resolveJson({
    session: {
      label: "race_json",
      jar: "normal",
      sites: ["app.example.com"],
      cookie_count: 7,
      token_headers: ["Authorization"],
      updated_at: "2026-12-29T00:00:00Z",
    },
  });
  await Promise.all([syncP, discP]);

  const st = await h.send({ type: "getState" });
  assert.equal(st.capturing, true);
  assert.equal(st.syncSession, false);
  assert.equal(st.sessionSynced, false);
  assert.equal(st.syncedCookieCount, 0);
  assert.deepEqual([...st.syncedTokenHeaders], []);
  assert.equal(st.lastSyncAt, "");
  assert.equal(h.sessionDeletes.length, 1);

  await h.send({ type: "stop" });
});

test("in-flight webRequest fallback requests drain across debugger upgrade while new onBeforeSendHeaders are ignored", async () => {
  const h = createHarness({
    attachFailCount: 1,
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "wr-1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  const started = await h.send({ type: "start", label: "upgrade_drain" });
  assert.equal(started.ok, true);
  assert.equal(started.mode, "webRequest");

  // Start two in-flight webRequests BEFORE debugger upgrade.
  h.listeners.webRequest.onBeforeRequest({
    requestId: "wr-inflight",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/inflight",
    requestBody: { formData: { step: ["1"] } },
  });
  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-inflight",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/inflight",
    requestHeaders: [{ name: "X-CSRF-Token", value: "csrf-inflight" }],
  });
  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-err",
    tabId: 10,
    method: "GET",
    url: "https://app.example.com/api/failing",
    requestHeaders: [],
  });

  // Upgrade to debugger mode while wr-inflight and wr-err are still in flight!
  h.listeners.tabUpdated(10, { status: "complete" });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal((await h.send({ type: "getState" })).mode, "debugger");

  // A NEW webRequest arriving after debugger upgrade must be ignored (CDP handles new requests).
  h.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-after-upgrade",
    tabId: 10,
    method: "GET",
    url: "https://app.example.com/api/new-after-upgrade",
    requestHeaders: [{ name: "Authorization", value: "Bearer ignored-wr" }],
  });
  h.listeners.webRequest.onCompleted({
    requestId: "wr-after-upgrade",
    tabId: 10,
    statusCode: 200,
    responseHeaders: [],
  });

  // Existing in-flight requests finish cleanly after debugger upgrade!
  h.listeners.webRequest.onHeadersReceived({
    requestId: "wr-inflight",
    tabId: 10,
    statusCode: 201,
    responseHeaders: [{ name: "X-Done", value: "yes" }],
  });
  h.listeners.webRequest.onCompleted({
    requestId: "wr-inflight",
    tabId: 10,
    statusCode: 201,
    responseHeaders: [{ name: "X-Done", value: "yes" }],
  });
  h.listeners.webRequest.onErrorOccurred({ requestId: "wr-err", tabId: 10 });

  await h.send({ type: "stop" });
  assert.deepEqual(
    h.postedExchanges.map((e) => `${e.status} ${e.url}`),
    ["201 https://app.example.com/api/inflight"]
  );
  assert.equal(h.postedExchanges[0].requestBody, "step=1");
  assert.equal(h.postedExchanges[0].responseHeaders["x-done"], "yes");
});

test("out-of-order request completion preserves newer token observations", async () => {
  const h = createHarness({
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  await h.send({ type: "start", label: "seq_test" });

  // Request A starts first (older seq), Request B starts second (newer seq).
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "req-A",
    request: {
      method: "POST",
      url: "https://app.example.com/api/items",
      headers: { "X-CSRF-Token": "csrf-old-A", "X-Api-Key": "only-in-A" },
    },
  });
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "req-B",
    request: {
      method: "POST",
      url: "https://app.example.com/api/items",
      headers: { "X-CSRF-Token": "csrf-new-B" },
    },
  });

  // Request B completes FIRST.
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "req-B",
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "req-B" });
  await new Promise((r) => setTimeout(r, 20));

  // Request A completes SECOND (out of order) -> must NOT revert X-CSRF-Token back to csrf-old-A!
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "req-A",
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "req-A" });
  await new Promise((r) => setTimeout(r, 20));

  await h.send({ type: "syncNow" });
  const tokens = h.sessionPosts.at(-1).body.tokens;
  const byName = Object.fromEntries(tokens.map((t) => [t.name, t.value]));
  assert.equal(byName["X-CSRF-Token"], "csrf-new-B", "older request A must not overwrite newer token from B");
  assert.equal(byName["X-Api-Key"], "only-in-A", "distinct header only present on A is still captured");

  await h.send({ type: "stop" });
});

test("CDP request with X-CSRF-Token in base headers and extension JWT in ExtraInfo Cookie never admits X-CSRF-Token", async () => {
  const h = createHarness({
    token: "artex-panel-jwt-secret",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  await h.send({ type: "start", label: "jwt_extra" });
  assert.equal(h.sessionPosts.length, 1);

  // Base requestWillBeSent has X-CSRF-Token without the extension JWT.
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "leak-1",
    request: {
      method: "POST",
      url: "https://app.example.com/api/action",
      headers: { "X-CSRF-Token": "must-not-leak-csrf" },
    },
  });

  // Even before completion/ExtraInfo, X-CSRF-Token must NOT have been admitted prematurely!
  await h.send({ type: "syncNow" });
  assert.deepEqual(h.sessionPosts.at(-1).body.tokens, []);

  // ExtraInfo arrives carrying the extension's own JWT inside Cookie.
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "leak-1",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "leak-1",
    headers: {
      Cookie: "artex_token=artex-panel-jwt-secret",
      "X-CSRF-Token": "must-not-leak-csrf",
    },
  });
  h.cdpEvent(10, "Network.responseReceivedExtraInfo", {
    requestId: "leak-1",
    headers: { "content-type": "application/json" },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "leak-1" });
  await new Promise((r) => setTimeout(r, 30));

  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens,
    [],
    "companion X-CSRF-Token from a request carrying the extension JWT in ExtraInfo Cookie must never be synced"
  );

  // A legitimate request whose ExtraInfo does NOT carry the extension JWT IS admitted cleanly.
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "clean-1",
    request: {
      method: "POST",
      url: "https://app.example.com/api/action",
      headers: { "X-CSRF-Token": "clean-csrf-ok" },
    },
  });
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "clean-1",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "clean-1",
    headers: { Cookie: "sid=s1", "X-CSRF-Token": "clean-csrf-ok" },
  });
  h.cdpEvent(10, "Network.responseReceivedExtraInfo", {
    requestId: "clean-1",
    headers: { "content-type": "application/json" },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "clean-1" });
  await new Promise((r) => setTimeout(r, 30));

  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens.map((t) => `${t.name}=${t.value}`),
    ["X-CSRF-Token=clean-csrf-ok"]
  );
  await h.send({ type: "stop" });
  assert.deepEqual(h.postedExchanges.map((e) => e.url), ["https://app.example.com/api/action"]);
});

test("popup.js tracks retryError separately from localError and clears retryError when debugger upgrades", async () => {
  const elements = new Map();
  const mkEl = (id) => {
    const handlers = {};
    const el = {
      id,
      value: "",
      checked: false,
      textContent: "",
      placeholder: "",
      className: "",
      hidden: false,
      addEventListener: (ev, fn) => {
        handlers[ev] = fn;
      },
      click: async () => {
        if (handlers.click) await handlers.click();
      },
    };
    elements.set(id, el);
    return el;
  };
  for (const id of [
    "jarBadge",
    "accountLabel",
    "status",
    "jarsSummary",
    "retryDebugger",
    "notice",
    "error",
    "save",
    "serverUrl",
    "token",
    "allowedHosts",
    "redactHeaders",
    "syncSession",
    "start",
    "stop",
    "flush",
  ]) {
    mkEl(id);
  }

  let currentMode = "webRequest";
  let retryResponse = { ok: false, error: "tab busy" };
  let pollFn = null;

  const chrome = {
    tabs: {
      query: async () => [{ id: 10, url: "https://app.example.com/", incognito: false }],
    },
    storage: {
      local: {
        get: async () => ({ serverUrl: "http://127.0.0.1:8787", token: "tok", allowedHosts: "" }),
        set: async () => {},
      },
    },
    runtime: {
      sendMessage: async (msg) => {
        if (msg.type === "getState") {
          return {
            jar: "normal",
            label: "account_a",
            capturing: true,
            mode: currentMode,
            tabId: 10,
            allowedHosts: ["app.example.com"],
            syncSession: true,
            sessionSynced: true,
            syncedCookieCount: 1,
            syncedTokenHeaders: [],
            ingested: 0,
            queued: 0,
            failed: 0,
            dropped: 0,
            fallbackReason: currentMode === "webRequest" ? "fallback active" : "",
            lastSyncError: "",
            lastError: "",
            jars: {
              normal: { capturing: true, mode: currentMode, label: "account_a", jar: "normal" },
              incognito: { capturing: false, mode: "idle", label: "account_b", jar: "incognito" },
            },
          };
        }
        if (msg.type === "retryDebugger") return retryResponse;
        return { ok: true };
      },
    },
  };

  const ctx = vm.createContext({
    document: { getElementById: (id) => elements.get(id) },
    chrome,
    URL,
    Set,
    setTimeout: () => 0,
    setInterval: (fn) => {
      pollFn = fn;
      return 1;
    },
    console,
  });
  vm.runInContext(readFileSync(new URL("../popup.js", import.meta.url), "utf8"), ctx);
  await new Promise((r) => setTimeout(r, 15));

  // Click Retry debugger while in webRequest mode -> retryError shown.
  await elements.get("retryDebugger").click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(elements.get("error").textContent, "Debugger retry failed: tab busy");

  // Polled state confirms automatic upgrade to debugger -> retryError clears!
  currentMode = "debugger";
  await pollFn();
  assert.equal(elements.get("error").textContent, "");

  // Now set BOTH a settings validation error (localError) AND a retryError in webRequest mode.
  currentMode = "webRequest";
  await pollFn();
  await elements.get("retryDebugger").click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(elements.get("error").textContent, "Debugger retry failed: tab busy");

  elements.get("serverUrl").value = "http://remote.insecure.example:8787";
  await elements.get("save").click();
  assert.match(elements.get("error").textContent, /Plain http:\/\//);

  // Automatic upgrade to debugger clears retryError while PRESERVING localError!
  currentMode = "debugger";
  await pollFn();
  assert.match(elements.get("error").textContent, /Plain http:\/\//);

  // Saving a valid URL clears localError, and retryError is already gone so error banner is empty.
  elements.get("serverUrl").value = "https://artex.example";
  await elements.get("save").click();
  assert.equal(elements.get("error").textContent, "");
});

test("unscoped getState selects sole active incognito capture from a normal tab while preserving explicit jar and dual-jar defaults", async () => {
  const normalTab = { id: 10, url: "https://app.example.com/normal", incognito: false };
  const incogTab = { id: 20, url: "https://app.example.com/incog", incognito: true };
  const h = createHarness({
    tabs: [normalTab, incogTab],
    cookies: [
      { name: "sid", value: "incog-1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "1" },
    ],
  });

  // Neither jar capturing -> unscoped getState follows active tab.
  h.setActiveTab(normalTab);
  const idleNormal = await h.send({ type: "getState" });
  assert.equal(idleNormal.jar, "normal");
  assert.equal(idleNormal.capturing, false);

  h.setActiveTab(incogTab);
  const idleIncog = await h.send({ type: "getState" });
  assert.equal(idleIncog.jar, "incognito");
  assert.equal(idleIncog.capturing, false);

  // Start ONLY incognito capture, then switch active tab back to Normal window.
  assert.equal((await h.send({ type: "start" })).ok, true);
  h.setActiveTab(normalTab);

  // Unscoped getState returns the sole active incognito capture.
  const soleActive = await h.send({ type: "getState" });
  assert.equal(soleActive.capturing, true);
  assert.equal(soleActive.jar, "incognito");
  assert.equal(soleActive.tabId, 20);
  assert.equal(soleActive.label, "account_b");

  // Explicit msg.jar still targets the explicitly requested jar.
  const explicitNormal = await h.send({ type: "getState", jar: "normal" });
  assert.equal(explicitNormal.capturing, false);
  assert.equal(explicitNormal.jar, "normal");
  assert.equal(explicitNormal.tabId, null);

  // When BOTH jars are capturing, unscoped getState follows the active tab.
  assert.equal((await h.send({ type: "start" })).ok, true);
  h.setActiveTab(normalTab);
  const dualNormal = await h.send({ type: "getState" });
  assert.equal(dualNormal.jar, "normal");
  assert.equal(dualNormal.tabId, 10);

  h.setActiveTab(incogTab);
  const dualIncog = await h.send({ type: "getState" });
  assert.equal(dualIncog.jar, "incognito");
  assert.equal(dualIncog.tabId, 20);

  await h.send({ type: "stop", jar: "normal" });
  await h.send({ type: "stop", jar: "incognito" });
});

test("stale pending request cannot re-insert an older token after newer value was evicted past 200 keys", async () => {
  const h = createHarness({
    allowedHosts: "*.example.com",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: ".example.com", path: "/", hostOnly: false, storeId: "0" }],
  });

  await h.send({ type: "start", label: "evict_seq" });

  // Request A starts first (older tokenSeq), waits for ExtraInfo.
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "req-stale-A",
    request: { method: "POST", url: "https://app.example.com/api/a", headers: {} },
  });

  // Request B starts second (newer tokenSeq) and completes immediately with newer X-CSRF-Token.
  emitCdpSimple(h.cdpEvent, 10, "req-fresh-B", "POST", "https://app.example.com/api/b", {
    "X-CSRF-Token": "csrf-newer-B",
  });

  // 205 distinct host/header keys arrive and evict app.example.com's X-CSRF-Token from the 200-entry map.
  for (let i = 0; i < 205; i++) {
    emitCdpSimple(h.cdpEvent, 10, `fill-${i}`, "GET", `https://svc${i}.example.com/api`, {
      Authorization: `Bearer fill-${i}`,
    });
  }
  await new Promise((r) => setTimeout(r, 30));

  await h.send({ type: "syncNow" });
  const beforeStale = h.sessionPosts.at(-1).body.tokens;
  assert.equal(beforeStale.length, 200);
  assert.equal(
    beforeStale.some((t) => t.host === "app.example.com" && t.name === "X-CSRF-Token"),
    false,
    "X-CSRF-Token should have been evicted from the 200-entry map"
  );

  // Now older Request A finally delivers ExtraInfo with stale X-CSRF-Token AND an unrelated X-Api-Key.
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "req-stale-A",
    headers: {
      "X-CSRF-Token": "csrf-stale-A",
      "X-Api-Key": "unrelated-key-A",
    },
  });
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "req-stale-A",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  h.cdpEvent(10, "Network.responseReceivedExtraInfo", {
    requestId: "req-stale-A",
    headers: { "content-type": "application/json" },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "req-stale-A" });
  await new Promise((r) => setTimeout(r, 30));

  await h.send({ type: "syncNow" });
  const afterStale = h.sessionPosts.at(-1).body.tokens;
  assert.equal(
    afterStale.some((t) => t.host === "app.example.com" && t.name === "X-CSRF-Token"),
    false,
    "stale request A must not re-insert evicted X-CSRF-Token"
  );
  assert.equal(
    afterStale.some((t) => t.host === "app.example.com" && t.name === "X-Api-Key" && t.value === "unrelated-key-A"),
    true,
    "unrelated key from request A must still be accepted"
  );

  // A genuinely newer request for app.example.com X-CSRF-Token IS accepted.
  emitCdpSimple(h.cdpEvent, 10, "req-newest-C", "POST", "https://app.example.com/api/c", {
    "X-CSRF-Token": "csrf-newest-C",
  });
  await new Promise((r) => setTimeout(r, 20));
  await h.send({ type: "syncNow" });
  const afterNewest = h.sessionPosts.at(-1).body.tokens;
  assert.equal(
    afterNewest.some((t) => t.host === "app.example.com" && t.name === "X-CSRF-Token" && t.value === "csrf-newest-C"),
    true,
    "newer observation after eviction must be accepted"
  );

  await h.send({ type: "stop" });
});

test("MV3 service-worker restart restores webRequest fallback capture and upgrades cleanly without persisting secrets", async () => {
  const sharedLocalStore = {
    serverUrl: "http://127.0.0.1:8787",
    token: "artex-panel-jwt-secret",
    allowedHosts: "app.example.com",
    redactHeaders: true,
    syncSession: true,
  };
  const sharedSessionStore = {};
  const sharedCookies = [
    { name: "sid", value: "secret-wr-cookie", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
  ];
  const sharedTabs = [{ id: 10, url: "https://app.example.com/login", incognito: false }];

  const scheduledDelays = [];
  const scaledTimers = (realSetTimeout) => (fn, ms) => {
    scheduledDelays.push(ms);
    return realSetTimeout(fn, ms >= 1000 ? 35 : ms);
  };

  // --- VM 1: start capture in webRequest fallback mode and capture first exchange ---
  const vm1 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    cookies: sharedCookies,
    tabs: sharedTabs,
    withTabsGet: true,
    attachFailCount: 1,
    timerWrap: scaledTimers,
  });

  const started = await vm1.send({ type: "start", label: "sso_user" });
  assert.equal(started.ok, true);
  assert.equal(started.mode, "webRequest");

  vm1.listeners.webRequest.onBeforeRequest({
    requestId: "wr-1",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/step1",
    requestBody: { formData: { step: ["1"] } },
  });
  vm1.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-1",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/step1",
    requestHeaders: [
      { name: "Authorization", value: "Bearer secret-wr1-tok" },
      { name: "Cookie", value: "sid=secret-wr-cookie" },
    ],
  });
  vm1.listeners.webRequest.onCompleted({
    requestId: "wr-1",
    tabId: 10,
    statusCode: 200,
    responseHeaders: [{ name: "Content-Type", value: "application/json" }],
  });

  // Auto-flush timer (3000ms, scaled to 35ms) drains queued webRequest work before MV3 suspension.
  await new Promise((r) => setTimeout(r, 80));
  assert.ok(scheduledDelays.includes(3000), `expected 3000ms webRequest flush delay in ${JSON.stringify(scheduledDelays)}`);
  assert.equal(vm1.postedExchanges.length, 1);
  assert.equal(vm1.postedExchanges[0].url, "https://app.example.com/api/step1");
  assert.equal(vm1.postedExchanges[0].requestHeaders.Authorization, "[REDACTED]");

  // Verify chrome.storage.session and chrome.storage.local NEVER hold target secrets
  // (and chrome.storage.session NEVER holds the ARTEX panel JWT).
  const sessionDump1 = JSON.stringify(sharedSessionStore);
  assert.equal(sessionDump1.includes("secret-wr-cookie"), false, "cookie value must never be in chrome.storage.session");
  assert.equal(sessionDump1.includes("secret-wr1-tok"), false, "token value must never be in chrome.storage.session");
  assert.equal(sessionDump1.includes("artex-panel-jwt-secret"), false, "ARTEX JWT must never be in chrome.storage.session");
  const localDump1 = JSON.stringify(sharedLocalStore);
  assert.equal(localDump1.includes("secret-wr-cookie"), false, "cookie value must never be in chrome.storage.local");
  assert.equal(localDump1.includes("secret-wr1-tok"), false, "token value must never be in chrome.storage.local");

  // --- VM 2: simulate MV3 service-worker restart sharing ONLY storage, cookies, and tabs ---
  const vm2 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    cookies: sharedCookies,
    tabs: sharedTabs,
    withTabsGet: true,
    attachFailCount: 0, // debugger attach succeeds once tab navigates
    timerWrap: scaledTimers,
  });

  // Fire webRequest events IMMEDIATELY on wake-up (before awaiting getState) to prove zero readyPromise race.
  vm2.listeners.webRequest.onBeforeRequest({
    requestId: "wr-2",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/step2",
    requestBody: { formData: { step: ["2"] } },
  });
  vm2.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-2",
    tabId: 10,
    method: "POST",
    url: "https://app.example.com/api/step2",
    requestHeaders: [
      { name: "Authorization", value: "Bearer secret-wr2-tok" },
      { name: "Cookie", value: "sid=secret-wr-cookie" },
    ],
  });
  vm2.listeners.webRequest.onCompleted({
    requestId: "wr-2",
    tabId: 10,
    statusCode: 201,
    responseHeaders: [{ name: "Content-Type", value: "application/json" }],
  });

  // Request carrying the ARTEX panel JWT after restart must still be excluded using reloaded config token.
  vm2.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-jwt",
    tabId: 10,
    method: "GET",
    url: "https://app.example.com/api/leak",
    requestHeaders: [{ name: "Authorization", value: "Bearer artex-panel-jwt-secret" }],
  });
  vm2.listeners.webRequest.onCompleted({
    requestId: "wr-jwt",
    tabId: 10,
    statusCode: 200,
    responseHeaders: [],
  });

  const restoredState = await vm2.send({ type: "getState" });
  assert.equal(restoredState.capturing, true);
  assert.equal(restoredState.mode, "webRequest");
  assert.equal(restoredState.tabId, 10);
  assert.equal(restoredState.label, "sso_user");
  assert.equal(restoredState.syncSession, true);
  assert.equal(
    restoredState.sessionSynced,
    false,
    "restored webRequest state must clear sessionSynced until a fresh sync succeeds"
  );
  assert.equal(restoredState.syncedCookieCount, 1, "historical syncedCookieCount metadata is preserved");
  assert.equal(vm2.badgeHistory[0], "WR");

  // Wait for scaled auto-flush + debounced session sync on VM 2.
  await new Promise((r) => setTimeout(r, 460));
  assert.equal(vm2.postedExchanges.length, 1);
  assert.equal(vm2.postedExchanges[0].url, "https://app.example.com/api/step2");
  assert.equal(vm2.postedExchanges[0].status, 201);
  assert.equal(vm2.postedExchanges[0].requestBody, "step=2");
  assert.equal(vm2.postedExchanges[0].requestHeaders.Authorization, "[REDACTED]");
  assert.equal(vm2.sessionPosts.length >= 1, true);
  assert.deepEqual(
    vm2.sessionPosts.at(-1).body.tokens.map((t) => `${t.name}=${t.value}`),
    ["Authorization=Bearer secret-wr2-tok"]
  );
  const syncedAfterRestart = await vm2.send({ type: "getState" });
  assert.equal(syncedAfterRestart.sessionSynced, true, "sessionSynced becomes true once post-restart sync succeeds");

  // Confirm storage still has zero secrets after restart capture.
  const sessionDump2 = JSON.stringify(sharedSessionStore);
  assert.equal(sessionDump2.includes("secret-wr-cookie"), false);
  assert.equal(sessionDump2.includes("secret-wr2-tok"), false);
  assert.equal(sessionDump2.includes("artex-panel-jwt-secret"), false);

  // Navigation complete on restarted worker upgrades cleanly to debugger mode!
  vm2.listeners.tabUpdated(10, { status: "complete" });
  await new Promise((r) => setTimeout(r, 30));
  const upgraded = await vm2.send({ type: "getState" });
  assert.equal(upgraded.capturing, true);
  assert.equal(upgraded.mode, "debugger");
  assert.equal(upgraded.ingested, 2);

  emitCdpSimple(vm2.cdpEvent, 10, "cdp-after-restart", "GET", "https://app.example.com/api/step3");
  await vm2.send({ type: "stop" });
  assert.equal(vm2.postedExchanges.length, 2);
  assert.equal(vm2.postedExchanges[1].url, "https://app.example.com/api/step3");
  assert.equal(vm2.postedExchanges[1].responseBody, '{"cdp":true}');
  assert.equal(vm2.sessionDeletes.length, 1);
  assert.equal(vm2.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/sso_user");

  // --- VM 3: restart after stop stays idle ---
  const vm3 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    cookies: sharedCookies,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const idleAfterStop = await vm3.send({ type: "getState" });
  assert.equal(idleAfterStop.capturing, false);
  assert.equal(idleAfterStop.mode, "idle");

  // --- VM 4: restart when tab was closed while suspended cleans up and revokes stale session ---
  const closedSessionStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "gone_tab_user",
        capturing: true,
        mode: "webRequest",
        tabId: 999,
        allowedHosts: ["app.example.com"],
        redactHeaders: false,
        syncSession: true,
        syncEpoch: 1,
        sessionSynced: true,
        syncedCookieCount: 1,
        syncedTokenHeaders: [],
        lastSyncAt: "",
        lastSyncError: "",
        ingested: 0,
        failed: 0,
        dropped: 0,
        queued: 0,
        lastError: "",
      },
      incognito: { jar: "incognito", capturing: false, mode: "idle" },
    },
  };
  const vm4 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: closedSessionStore,
    cookies: sharedCookies,
    tabs: sharedTabs, // tab 999 does not exist
    withTabsGet: true,
  });
  const deadTabState = await vm4.send({ type: "getState" });
  assert.equal(deadTabState.capturing, false);
  assert.equal(deadTabState.mode, "idle");
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(vm4.sessionDeletes.length, 1);
  assert.equal(vm4.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/gone_tab_user");
});

test("CDP observes approved token headers on open streaming requests as soon as ExtraInfo arrives while rejecting JWT-bearing ExtraInfo", async () => {
  const h = createHarness({
    token: "artex-panel-jwt-secret",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  await h.send({ type: "start", label: "stream_user" });

  // 1. Streaming / SSE request with base X-CSRF-Token and ExtraInfo Authorization (no loadingFinished!).
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "sse-1",
    request: {
      method: "GET",
      url: "https://app.example.com/events",
      headers: { Accept: "text/event-stream", "X-CSRF-Token": "sse-csrf-1" },
    },
  });

  // Before ExtraInfo arrives, base headers must NOT be admitted prematurely.
  await h.send({ type: "syncNow" });
  assert.deepEqual(h.sessionPosts.at(-1).body.tokens, []);

  // ExtraInfo arrives with complete headers (and NO extension JWT) — stream remains open (no loadingFinished).
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "sse-1",
    headers: { Authorization: "Bearer sse-live-token", Cookie: "sid=s1" },
  });
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "sse-1",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "text/event-stream" } },
  });

  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens.map((t) => `${t.name}=${t.value}`).sort(),
    ["Authorization=Bearer sse-live-token", "X-CSRF-Token=sse-csrf-1"],
    "streaming request tokens must sync as soon as approved ExtraInfo arrives without waiting for loadingFinished"
  );

  // 2. Open request carrying base X-CSRF-Token + extension JWT inside ExtraInfo Cookie must NEVER admit tokens.
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "sse-jwt",
    request: {
      method: "GET",
      url: "https://app.example.com/events-jwt",
      headers: { "X-CSRF-Token": "blocked-csrf" },
    },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "sse-jwt",
    headers: {
      Cookie: "artex_token=artex-panel-jwt-secret",
      "X-Api-Key": "blocked-companion-key",
    },
  });

  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens.map((t) => `${t.name}=${t.value}`).sort(),
    ["Authorization=Bearer sse-live-token", "X-CSRF-Token=sse-csrf-1"],
    "JWT-bearing ExtraInfo must reject all companion headers"
  );

  // Finishing sse-jwt later still drops it from recorded traffic and rejects tokens on responseReceived.
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "sse-jwt",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "text/plain" } },
  });
  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens.map((t) => `${t.name}=${t.value}`).sort(),
    ["Authorization=Bearer sse-live-token", "X-CSRF-Token=sse-csrf-1"],
    "JWT-bearing ExtraInfo must stay rejected on responseReceived"
  );
  h.cdpEvent(10, "Network.responseReceivedExtraInfo", {
    requestId: "sse-jwt",
    headers: { "content-type": "text/plain" },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "sse-jwt" });
  await new Promise((r) => setTimeout(r, 20));

  // 3. Open streaming request where responseReceived confirms hasExtraInfo: false (no loadingFinished!).
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "sse-noextra",
    request: {
      method: "GET",
      url: "https://app.example.com/stream-noextra",
      headers: { "X-Api-Key": "noextra-stream-key" },
    },
  });
  await h.send({ type: "syncNow" });
  assert.equal(
    h.sessionPosts.at(-1).body.tokens.some((t) => t.name === "X-Api-Key"),
    false,
    "must not admit base headers before responseReceived confirms hasExtraInfo is false"
  );
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "sse-noextra",
    hasExtraInfo: false,
    response: { status: 200, headers: { "content-type": "text/event-stream" } },
  });
  await h.send({ type: "syncNow" });
  assert.equal(
    h.sessionPosts.at(-1).body.tokens.some((t) => t.name === "X-Api-Key" && t.value === "noextra-stream-key"),
    true,
    "hasExtraInfo: false stream must observe tokens immediately on responseReceived"
  );

  // 4. Early ExtraInfo arriving before requestWillBeSent on an open stream (no loadingFinished!):
  // must wait for responseReceived to confirm hop ownership, then observe immediately.
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "sse-early",
    headers: { "X-Session-Token": "early-stream-tok" },
  });
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "sse-early",
    request: { method: "GET", url: "https://app.example.com/stream-early", headers: {} },
  });
  await h.send({ type: "syncNow" });
  assert.equal(
    h.sessionPosts.at(-1).body.tokens.some((t) => t.name === "X-Session-Token"),
    false,
    "early ExtraInfo must not be admitted before responseReceived confirms hop ownership"
  );
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "sse-early",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "text/event-stream" } },
  });
  await h.send({ type: "syncNow" });
  assert.equal(
    h.sessionPosts.at(-1).body.tokens.some((t) => t.name === "X-Session-Token" && t.value === "early-stream-tok"),
    true,
    "early ExtraInfo followed by responseReceived must observe tokens immediately without loadingFinished"
  );

  // 5. Late ExtraInfo arriving after responseReceived (hasExtraInfo: true) on an open stream (no loadingFinished!).
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "sse-late-extra",
    request: { method: "GET", url: "https://app.example.com/stream-late", headers: {} },
  });
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "sse-late-extra",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "text/event-stream" } },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "sse-late-extra",
    headers: { "X-Auth-Token": "late-extra-stream-tok" },
  });
  await h.send({ type: "syncNow" });
  assert.equal(
    h.sessionPosts.at(-1).body.tokens.some((t) => t.name === "X-Auth-Token" && t.value === "late-extra-stream-tok"),
    true,
    "ExtraInfo arriving after responseReceived must observe tokens immediately without loadingFinished"
  );

  await h.send({ type: "stop" });
  assert.deepEqual(h.postedExchanges, [], "JWT-bearing request must not be ingested");
});

test("partitioned cookies never emit duplicate (name, domain, path, hostOnly) records or overwrite across partitions", async () => {
  // 1. Captured tab is https://a.example/ with both a.example and b.example in scope:
  // sid=a-session (partitioned under https://a.example) and sid=b-session (partitioned under https://b.example)
  // share the exact same (name, domain, path, hostOnly). Only a-session matches the captured tab's partition.
  const hTabA = createHarness({
    allowedHosts: "a.example, b.example, shared.example",
    tabs: [{ id: 10, url: "https://a.example/home", incognito: false }],
    cookies: [
      {
        name: "sid",
        value: "a-session",
        domain: "shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://a.example" },
        storeId: "0",
      },
      {
        name: "sid",
        value: "b-session",
        domain: "shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://b.example" },
        storeId: "0",
      },
    ],
  });
  assert.equal((await hTabA.send({ type: "start", label: "part_a" })).ok, true);
  assert.deepEqual(
    hTabA.sessionPosts[0].body.cookies.map((c) => `${c.name}=${c.value}`),
    ["sid=a-session"],
    "only the captured tab's partition cookie should be posted; b-session must never overwrite a-session"
  );
  await hTabA.send({ type: "stop" });

  // 2. Captured tab is https://other.example/ (neither a.example nor b.example):
  // neither foreign partition cookie is admitted.
  const hOther = createHarness({
    allowedHosts: "other.example, a.example, b.example, shared.example",
    tabs: [{ id: 10, url: "https://other.example/home", incognito: false }],
    cookies: [
      {
        name: "sid",
        value: "a-session",
        domain: "shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://a.example" },
        storeId: "0",
      },
      {
        name: "sid",
        value: "b-session",
        domain: "shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://b.example" },
        storeId: "0",
      },
    ],
  });
  assert.equal((await hOther.send({ type: "start", label: "part_other" })).ok, true);
  assert.deepEqual(hOther.sessionPosts[0].body.cookies, []);
  await hOther.send({ type: "stop" });

  // 3. Ambiguous cross-partition collision on the SAME vault key (name, domain, path, hostOnly)
  // even when both partitions match the captured tab (e.g. sub.a.example vs parent a.example, or
  // hasCrossSiteAncestor false vs true): fail closed and drop BOTH conflicting entries, while
  // preserving unpartitioned winners and non-colliding partitioned cookies (including duplicates from
  // overlapping domain queries).
  const hAmbiguous = createHarness({
    allowedHosts: "sub.a.example, a.example, api.shared.example",
    tabs: [{ id: 10, url: "https://sub.a.example/app", incognito: false }],
    cookies: [
      // Colliding partitioned cookies (different topLevelSite matching tab): both dropped!
      {
        name: "sid",
        value: "sub-part-val",
        domain: "api.shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://sub.a.example" },
        storeId: "0",
      },
      {
        name: "sid",
        value: "parent-part-val",
        domain: "api.shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://a.example" },
        storeId: "0",
      },
      // Colliding hasCrossSiteAncestor partitions: both dropped!
      {
        name: "csrf",
        value: "cs-false",
        domain: "api.shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://a.example", hasCrossSiteAncestor: false },
        storeId: "0",
      },
      {
        name: "csrf",
        value: "cs-true",
        domain: "api.shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://a.example", hasCrossSiteAncestor: true },
        storeId: "0",
      },
      // Partitioned first, then unpartitioned for same vault key: unpartitioned MUST win!
      {
        name: "pref",
        value: "part-pref",
        domain: "api.shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://sub.a.example" },
        storeId: "0",
      },
      {
        name: "pref",
        value: "unpart-pref",
        domain: "api.shared.example",
        path: "/",
        hostOnly: true,
        storeId: "0",
      },
      // Single unambiguous partitioned cookie (returned across both api.shared.example & shared.example queries): kept once!
      {
        name: "single_part",
        value: "only-one",
        domain: "api.shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://a.example" },
        storeId: "0",
      },
    ],
  });
  assert.equal((await hAmbiguous.send({ type: "start", label: "part_ambig" })).ok, true);
  assert.deepEqual(
    hAmbiguous.sessionPosts[0].body.cookies.map((c) => `${c.name}=${c.value}`).sort(),
    ["pref=unpart-pref", "single_part=only-one"],
    "ambiguous cross-partition collisions must fail closed while unpartitioned cookies win and unique partitions survive"
  );
  await hAmbiguous.send({ type: "stop" });
});

test("stalled /api/traffic/ingest during stop times out cleanly, wipes tokens, revokes session, and allows restart", async () => {
  const scheduledTimeouts = [];
  const scaledTimers = (realSetTimeout) => (fn, ms) => {
    scheduledTimeouts.push(ms);
    return realSetTimeout(fn, ms >= 1000 ? 35 : ms);
  };

  let stallIngest = true;
  let ingestSignals = [];

  const h = createHarness({
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    timerWrap: scaledTimers,
    onFetch: async (url, init) => {
      if (url.endsWith("/api/traffic/ingest") && stallIngest) {
        ingestSignals.push(init.signal);
        return new Promise(() => {}); // stalled ingest server
      }
      return undefined;
    },
  });

  assert.equal((await h.send({ type: "start", label: "ingest_stall" })).ok, true);
  emitCdpSimple(h.cdpEvent, 10, "req-1", "GET", "https://app.example.com/api/me", {
    Authorization: "Bearer live-secret-tok",
  });
  await new Promise((r) => setTimeout(r, 20));
  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens.map((t) => `${t.name}=${t.value}`),
    ["Authorization=Bearer live-secret-tok"]
  );

  // Stop while /api/traffic/ingest stalls: must finish promptly via INGEST_FLUSH_TIMEOUT_MS,
  // re-queue the failed batch, revoke the server session, and finalize local state.
  const stopRes = await h.send({ type: "stop" });
  assert.equal(stopRes.ok, true);
  assert.ok(scheduledTimeouts.includes(5000), `expected 5000ms ingest timeout in ${JSON.stringify(scheduledTimeouts)}`);
  assert.equal(ingestSignals.length, 1, "stop must exit flush loop after single bounded ingest timeout");
  assert.ok(ingestSignals[0] && ingestSignals[0].aborted, "stalled ingest AbortController must be aborted");
  assert.equal(h.sessionDeletes.length, 1, "stop must still call DELETE /api/traffic/sessions/<label>");
  assert.equal(h.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/ingest_stall");
  assert.equal(h.detachCalls.length, 1);

  const stAfter = await h.send({ type: "getState" });
  assert.equal(stAfter.capturing, false);
  assert.equal(stAfter.mode, "idle");
  assert.equal(stAfter.sessionSynced, false);
  assert.equal(stAfter.queued, 1, "failed batch must be preserved in queue");
  assert.match(stAfter.lastError, /timed out/i);

  // Subsequent start succeeds immediately (not stuck in "currently stopping") and tokens were wiped.
  stallIngest = false;
  const restarted = await h.send({ type: "start", label: "ingest_stall" });
  assert.equal(restarted.ok, true);
  assert.deepEqual(h.sessionPosts.at(-1).body.tokens, [], "in-memory tokens must be wiped on stop");

  // Also test stop while an ingest flush is ALREADY stalled in flight (must exit after that single timeout, not retry!).
  stallIngest = true;
  ingestSignals = [];
  emitCdpSimple(h.cdpEvent, 10, "req-2", "GET", "https://app.example.com/api/me2", {
    Authorization: "Bearer live-secret-tok-2",
  });
  await new Promise((r) => setTimeout(r, 20));
  const flushInFlight = h.send({ type: "flushNow" });
  await new Promise((r) => setTimeout(r, 5));
  const stopWhileFlushing = await h.send({ type: "stop" });
  await flushInFlight;
  assert.equal(stopWhileFlushing.ok, true);
  assert.equal(ingestSignals.length, 1, "stop must not start a second stalled ingest flush after in-flight timeout");
  assert.equal(h.sessionDeletes.length, 2, "stop must revoke session after in-flight ingest times out");
  assert.equal((await h.send({ type: "getState" })).capturing, false);
});

test("cached redirect hop without ExtraInfo never steals early ExtraInfo tokens from the next redirect hop", async () => {
  const h = createHarness({
    allowedHosts: "a.example.com, b.example.com",
    tabs: [{ id: 10, url: "https://a.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "a.example.com", path: "/", hostOnly: true, storeId: "0" }],
  });

  await h.send({ type: "start", label: "redir_hop" });

  // 1. Exact regression probe:
  // Hop A (a.example.com) starts and will return a cached redirect with redirectHasExtraInfo: false.
  // Hop B (b.example.com)'s requestWillBeSentExtraInfo arrives BEFORE hop B's requestWillBeSent redirect event!
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "r-cached",
    request: { method: "GET", url: "https://a.example.com/start", headers: {} },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "r-cached",
    headers: { Authorization: "Bearer b-secret" },
  });

  // Before the redirect event confirms hop ownership, b-secret MUST NOT be stored under a.example.com!
  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens,
    [],
    "early hop B ExtraInfo must never be attributed to hop A before hop confirmation"
  );

  // Now hop B's redirect event arrives confirming hop A had redirectHasExtraInfo: false.
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "r-cached",
    redirectHasExtraInfo: false,
    redirectResponse: { status: 302, headers: { location: "https://b.example.com/dest" } },
    request: { method: "GET", url: "https://b.example.com/dest", headers: {} },
  });

  // Before hop B's responseReceived confirms hasExtraInfo: true, neither host has b-secret yet.
  await h.send({ type: "syncNow" });
  assert.equal(
    h.sessionPosts.at(-1).body.tokens.some((t) => t.host === "a.example.com"),
    false,
    "a.example.com must never receive hop B's token"
  );

  // Hop B's responseReceived arrives (hasExtraInfo: true) — even BEFORE loadingFinished (streaming!),
  // b-secret is stored ONLY under b.example.com and NEVER under a.example.com!
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "r-cached",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "text/event-stream" } },
  });
  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens.map((t) => `${t.host}|${t.name}=${t.value}`),
    ["b.example.com|Authorization=Bearer b-secret"],
    "b-secret must be stored ONLY under b.example.com immediately on responseReceived"
  );

  // Finishing the request keeps attribution exclusively under b.example.com.
  h.cdpEvent(10, "Network.responseReceivedExtraInfo", {
    requestId: "r-cached",
    headers: { "content-type": "text/event-stream" },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "r-cached" });
  await new Promise((r) => setTimeout(r, 30));
  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens.map((t) => `${t.host}|${t.name}=${t.value}`),
    ["b.example.com|Authorization=Bearer b-secret"]
  );

  // 2. Redirect where hop A DOES have redirectHasExtraInfo: true observes hop A's token under A
  // and hop B's token under B cleanly without cross-contamination.
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "r-both",
    request: { method: "GET", url: "https://a.example.com/auth", headers: {} },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "r-both",
    headers: { "X-CSRF-Token": "a-csrf" },
  });
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "r-both",
    redirectHasExtraInfo: true,
    redirectResponse: { status: 302, headers: { location: "https://b.example.com/after" } },
    request: { method: "GET", url: "https://b.example.com/after", headers: {} },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "r-both",
    headers: { "X-CSRF-Token": "b-csrf" },
  });
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "r-both",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  await h.send({ type: "syncNow" });
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens.map((t) => `${t.host}|${t.name}=${t.value}`).sort(),
    [
      "a.example.com|X-CSRF-Token=a-csrf",
      "b.example.com|Authorization=Bearer b-secret",
      "b.example.com|X-CSRF-Token=b-csrf",
    ]
  );

  await h.send({ type: "stop" });
});

test("restarting after a failed stop flushes retained queue to the previous owner's destination before starting the new session", async () => {
  let failOldIngest = true;
  const h = createHarness({
    serverUrl: "https://artex-old.example",
    token: "old-panel-jwt",
    redactHeaders: true,
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    onFetch: async (url, init, defaultFetch) => {
      if (url === "https://artex-old.example/api/traffic/ingest" && failOldIngest) {
        return {
          ok: false,
          status: 503,
          text: async () => "old server unavailable",
          json: async () => ({}),
        };
      }
      return defaultFetch(url, init);
    },
  });

  // Session 1 captures two exchanges (with redactHeaders: true) and Stop's final flush fails.
  assert.equal((await h.send({ type: "start", label: "sess_old" })).ok, true);
  emitCdpSimple(h.cdpEvent, 10, "old-1", "GET", "https://app.example.com/api/first", {
    Authorization: "Bearer app-secret-1",
  });
  emitCdpSimple(h.cdpEvent, 10, "old-2", "POST", "https://app.example.com/api/second", {
    Cookie: "sid=s1",
  });
  await new Promise((r) => setTimeout(r, 20));

  const stopOld = await h.send({ type: "stop" });
  assert.equal(stopOld.ok, true);
  const stAfterStop = await h.send({ type: "getState" });
  assert.equal(stAfterStop.capturing, false);
  assert.equal(stAfterStop.queued, 2, "failed stop must retain both exchanges in prev.queue");
  assert.equal(h.ingestCalls.length, 0);

  // Switch configured destination to a NEW ARTEX server/token/redaction policy, and bring the OLD server back up.
  h.store.serverUrl = "https://artex-new.example";
  h.store.token = "new-panel-jwt";
  h.store.redactHeaders = false;
  failOldIngest = false;

  // Starting Session 2 on the same jar MUST first flush prev.queue to the OLD owner's destination.
  const startedNew = await h.send({ type: "start", label: "sess_new" });
  assert.equal(startedNew.ok, true);
  assert.equal(startedNew.label, "sess_new");

  assert.equal(h.ingestCalls.length, 1, "retained queue must be flushed before replacing prev owner");
  assert.equal(h.ingestCalls[0].url, "https://artex-old.example/api/traffic/ingest");
  assert.equal(h.ingestCalls[0].headers.Authorization, "Bearer old-panel-jwt");
  assert.deepEqual(
    h.ingestCalls[0].body.exchanges.map((e) => e.url),
    ["https://app.example.com/api/first", "https://app.example.com/api/second"]
  );
  assert.equal(
    h.ingestCalls[0].body.exchanges[0].requestHeaders.Authorization,
    "[REDACTED]",
    "retained exchanges must keep the previous session's redaction"
  );

  // Session 2 synced to the NEW destination and captures new traffic to the NEW destination without redaction.
  assert.equal(h.sessionPosts.at(-1).url, "https://artex-new.example/api/traffic/sessions");
  assert.equal(h.sessionPosts.at(-1).headers.Authorization, "Bearer new-panel-jwt");
  emitCdpSimple(h.cdpEvent, 10, "new-1", "GET", "https://app.example.com/api/third", {
    Authorization: "Bearer new-app-tok",
  });
  await new Promise((r) => setTimeout(r, 20));
  await h.send({ type: "stop" });

  assert.equal(h.ingestCalls.length, 2);
  assert.equal(h.ingestCalls[1].url, "https://artex-new.example/api/traffic/ingest");
  assert.equal(h.ingestCalls[1].headers.Authorization, "Bearer new-panel-jwt");
  assert.deepEqual(
    h.ingestCalls[1].body.exchanges.map((e) => e.url),
    ["https://app.example.com/api/third"]
  );
  assert.equal(h.ingestCalls[1].body.exchanges[0].requestHeaders.Authorization, "Bearer new-app-tok");

  // Retained credentials must never be persisted to chrome.storage.session.
  const dumpedSessionStorage = JSON.stringify(h.sessionStorageWrites);
  assert.equal(dumpedSessionStorage.includes("old-panel-jwt"), false);
  assert.equal(dumpedSessionStorage.includes("new-panel-jwt"), false);
});

test("failed retained-queue flush on restart aborts start, preserves prev.queue, serializes concurrent starts, and allows retry after recovery", async () => {
  let failOldIngest = true;
  let gateNextOldIngest = false;
  let releaseOldIngest = null;
  let oldIngestAttempts = 0;

  const h = createHarness({
    serverUrl: "https://artex-old.example",
    token: "old-panel-jwt",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    onFetch: async (url, init, defaultFetch) => {
      if (url === "https://artex-old.example/api/traffic/ingest") {
        oldIngestAttempts++;
        if (gateNextOldIngest) {
          gateNextOldIngest = false;
          await new Promise((resolve) => {
            releaseOldIngest = resolve;
          });
        }
        if (failOldIngest) {
          return {
            ok: false,
            status: 503,
            text: async () => "still down",
            json: async () => ({}),
          };
        }
      }
      return defaultFetch(url, init);
    },
  });

  // Session 1 captures an exchange and Stop fails to flush it.
  assert.equal((await h.send({ type: "start", label: "sess_retry" })).ok, true);
  assert.equal(h.attachCalls.length, 1);
  emitCdpSimple(h.cdpEvent, 10, "keep-1", "GET", "https://app.example.com/api/keep");
  await new Promise((r) => setTimeout(r, 20));
  await h.send({ type: "stop" });
  assert.equal(oldIngestAttempts, 1);
  assert.equal((await h.send({ type: "getState" })).queued, 1);

  // Switch configured destination, then restart while old server is STILL failing (gated so we can test concurrency).
  h.store.serverUrl = "https://artex-new.example";
  h.store.token = "new-panel-jwt";
  gateNextOldIngest = true;

  const restartP = h.send({ type: "start", label: "sess_after_fail" });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(oldIngestAttempts, 2, "restart must attempt to flush retained queue to old destination");

  // Concurrent start on the same jar while retained-queue flush is in flight must be rejected via pendingStarts.
  const concurrentRes = await h.send({ type: "start", label: "sess_concurrent" });
  assert.equal(concurrentRes.ok, false);
  assert.match(concurrentRes.error, /already in progress/i);
  assert.equal(oldIngestAttempts, 2, "concurrent start must not launch a duplicate flush");

  // Let the retry flush fail with 503.
  releaseOldIngest();
  const failedRestart = await restartP;
  assert.equal(failedRestart.ok, false);
  assert.match(failedRestart.error, /retained.*queued/i);
  assert.match(failedRestart.error, /503/);

  // prev owner and its retained queue MUST remain intact; no debugger attach or new-server session sync happened.
  assert.equal(h.attachCalls.length, 1, "failed retained-queue flush must not attach debugger for a new session");
  assert.equal(
    h.sessionPosts.some((p) => p.url.startsWith("https://artex-new.example")),
    false,
    "failed restart must not sync to the new server"
  );
  const stPreserved = await h.send({ type: "getState" });
  assert.equal(stPreserved.capturing, false);
  assert.equal(stPreserved.mode, "idle");
  assert.equal(stPreserved.queued, 1, "prev.queue must be preserved intact on failed restart");
  assert.equal(h.sessionStore.jars.normal.queued, 1, "saved session state must reflect preserved queue");

  // Once the old server recovers, retrying start succeeds (proving pendingStarts was cleaned up in finally).
  failOldIngest = false;
  const recoveredStart = await h.send({ type: "start", label: "sess_after_recovery" });
  assert.equal(recoveredStart.ok, true);
  assert.equal(h.attachCalls.length, 2);
  assert.equal(h.ingestCalls.length, 1);
  assert.equal(h.ingestCalls[0].url, "https://artex-old.example/api/traffic/ingest");
  assert.equal(h.ingestCalls[0].headers.Authorization, "Bearer old-panel-jwt");
  assert.deepEqual(
    h.ingestCalls[0].body.exchanges.map((e) => e.url),
    ["https://app.example.com/api/keep"]
  );
  assert.equal(h.sessionPosts.at(-1).url, "https://artex-new.example/api/traffic/sessions");

  await h.send({ type: "stop" });
});

test("top-level tab navigation and service-worker restoration refresh partition context for CHIPS partitioned cookies", async () => {
  // 1. Live top-level navigation refreshes partitionHost/partitionScheme and triggers immediate session sync.
  const h = createHarness({
    allowedHosts: "a.example, b.example, shared.example",
    tabs: [{ id: 10, url: "https://a.example/home", incognito: false }],
    cookies: [
      {
        name: "sid",
        value: "a-part",
        domain: "shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://a.example" },
        storeId: "0",
      },
      {
        name: "existing_b",
        value: "b-pre",
        domain: "shared.example",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://b.example" },
        storeId: "0",
      },
    ],
  });

  assert.equal((await h.send({ type: "start", label: "nav_part" })).ok, true);
  assert.equal(h.sessionPosts.length, 1);
  assert.deepEqual(
    h.sessionPosts[0].body.cookies.map((c) => `${c.name}=${c.value}`),
    ["sid=a-part"],
    "before navigation only https://a.example partitioned cookies are synced"
  );

  // Non-http(s) URL (about:blank) must NOT clobber partition context or trigger a spurious sync.
  h.listeners.tabUpdated(10, { url: "about:blank" }, { id: 10, url: "about:blank", incognito: false });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(h.sessionPosts.length, 1);
  assert.equal((await h.send({ type: "getState" })).jars.normal.partitionHost, "a.example");

  // Top-level navigation from https://a.example -> https://b.example updates partition context, saves state,
  // and immediately triggers a fresh session sync with https://b.example partitioned cookies.
  h.listeners.tabUpdated(
    10,
    { url: "https://b.example/dashboard" },
    { id: 10, url: "https://b.example/dashboard", incognito: false }
  );
  await new Promise((r) => setTimeout(r, 20));

  const stNav = await h.send({ type: "getState" });
  assert.equal(stNav.jars.normal.partitionHost, "b.example");
  assert.equal(stNav.jars.normal.partitionScheme, "https:");
  assert.equal(h.sessionStore.jars.normal.partitionHost, "b.example");
  assert.equal(h.sessionPosts.length, 2, "top-level partition change must immediately sync session");
  assert.deepEqual(
    h.sessionPosts[1].body.cookies.map((c) => `${c.name}=${c.value}`),
    ["existing_b=b-pre"]
  );

  // A new cookie for shared.example partitioned under https://b.example created after navigation is synced!
  h.emitCookieChange(
    {
      name: "sid_b",
      value: "b-created",
      domain: "shared.example",
      path: "/",
      hostOnly: true,
      partitionKey: { topLevelSite: "https://b.example" },
      storeId: "0",
    },
    false
  );
  await new Promise((r) => setTimeout(r, 460));
  assert.equal(h.sessionPosts.length, 3);
  assert.deepEqual(
    h.sessionPosts[2].body.cookies.map((c) => `${c.name}=${c.value}`).sort(),
    ["existing_b=b-pre", "sid_b=b-created"],
    "CHIPS cookie under https://b.example must be synced to /api/traffic/sessions after navigation"
  );
  await h.send({ type: "stop" });

  // 2. Service-worker restoration reconciles stale saved partitionHost with live chrome.tabs.get(tabId)
  // before triggering the restored session sync.
  const sharedLocalStore = {
    serverUrl: "http://127.0.0.1:8787",
    token: "artex-panel-jwt-secret",
    allowedHosts: "a.example, b.example, shared.example",
    redactHeaders: false,
    syncSession: true,
  };
  const sharedSessionStore = {};
  const sharedTabs = [{ id: 10, url: "https://a.example/start", incognito: false }];
  const sharedCookies = [
    {
      name: "sid",
      value: "a-stale",
      domain: "shared.example",
      path: "/",
      hostOnly: true,
      partitionKey: { topLevelSite: "https://a.example" },
      storeId: "0",
    },
  ];

  const vm1 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    cookies: sharedCookies,
    withTabsGet: true,
    attachFailCount: 1, // enter webRequest fallback mode
  });
  const startedWr = await vm1.send({ type: "start", label: "restore_part" });
  assert.equal(startedWr.ok, true);
  assert.equal(startedWr.mode, "webRequest");
  assert.equal(sharedSessionStore.jars.normal.partitionHost, "a.example");

  // While the service worker is suspended, the tab navigates to https://b.example and acquires a b.example CHIPS cookie.
  sharedTabs[0].url = "https://b.example/after-suspend";
  sharedCookies.push({
    name: "sid_b_restored",
    value: "b-fresh",
    domain: "shared.example",
    path: "/",
    hostOnly: true,
    partitionKey: { topLevelSite: "https://b.example" },
    storeId: "0",
  });

  const vm2 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    cookies: sharedCookies,
    withTabsGet: true,
  });
  const restoredState = await vm2.send({ type: "getState" });
  assert.equal(restoredState.capturing, true);
  assert.equal(restoredState.jars.normal.partitionHost, "b.example");
  assert.equal(restoredState.jars.normal.partitionScheme, "https:");
  assert.equal(sharedSessionStore.jars.normal.partitionHost, "b.example");

  await new Promise((r) => setTimeout(r, 20));
  assert.equal(vm2.sessionPosts.length >= 1, true, "reconciled partition context on restore must sync session");
  assert.deepEqual(
    vm2.sessionPosts.at(-1).body.cookies.map((c) => `${c.name}=${c.value}`),
    ["sid_b_restored=b-fresh"],
    "restored session sync must use reconciled https://b.example partition"
  );
  await vm2.send({ type: "stop" });

  // 3. Restoration when chrome.tabs.get is unavailable still preserves saved partition metadata gracefully.
  const noTabsGetSessionStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "legacy_restore",
        capturing: true,
        mode: "webRequest",
        tabId: 10,
        allowedHosts: ["a.example", "b.example", "shared.example"],
        partitionScheme: "https:",
        partitionHost: "a.example",
        redactHeaders: false,
        syncSession: true,
        syncEpoch: 1,
        sessionSynced: false,
        syncedCookieCount: 0,
        syncedTokenHeaders: [],
        lastSyncAt: "",
        lastSyncError: "",
        ingested: 0,
        failed: 0,
        dropped: 0,
        queued: 0,
        lastError: "",
      },
      incognito: { jar: "incognito", capturing: false, mode: "idle" },
    },
  };
  const vmLegacy = createHarness({
    localStore: sharedLocalStore,
    sessionStore: noTabsGetSessionStore,
    tabs: sharedTabs,
    cookies: sharedCookies,
    withTabsGet: false,
  });
  const legacyState = await vmLegacy.send({ type: "getState" });
  assert.equal(legacyState.capturing, true);
  assert.equal(legacyState.jars.normal.partitionHost, "a.example");
  await vmLegacy.send({ type: "stop" });
});

test("active flush and failed-stop retry stay pinned to the capture session's destination when serverUrl changes mid-capture", async () => {
  let failServerA = true;
  const serverAAttempts = [];
  const serverBAttempts = [];

  const h = createHarness({
    serverUrl: "https://artex-a.example",
    token: "token-a",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    onFetch: async (url, init, defaultFetch) => {
      if (url === "https://artex-a.example/api/traffic/ingest") {
        serverAAttempts.push({ url, auth: init.headers?.Authorization, body: JSON.parse(init.body) });
        if (failServerA) {
          return { ok: false, status: 503, text: async () => "server A down", json: async () => ({}) };
        }
      }
      if (url === "https://artex-b.example/api/traffic/ingest") {
        serverBAttempts.push({ url, auth: init.headers?.Authorization, body: JSON.parse(init.body) });
      }
      return defaultFetch(url, init);
    },
  });

  // Start capture on Server A and queue one exchange.
  assert.equal((await h.send({ type: "start", label: "pin_dest" })).ok, true);
  emitCdpSimple(h.cdpEvent, 10, "a-1", "GET", "https://app.example.com/api/one");
  await new Promise((r) => setTimeout(r, 20));

  // Switch configured destination to valid Server B mid-capture before pressing Stop.
  h.store.serverUrl = "https://artex-b.example";
  h.store.token = "token-b";

  // Attempt 1 (Stop) MUST still target Server A with token-a (never jumping to Server B).
  assert.equal((await h.send({ type: "stop" })).ok, true);
  assert.equal(serverAAttempts.length, 1);
  assert.equal(serverAAttempts[0].auth, "Bearer token-a");
  assert.equal(serverBAttempts.length, 0, "active Stop flush must not jump to Server B");
  assert.equal((await h.send({ type: "getState" })).queued, 1);

  // Bring Server A back up and retry via flushNow: Attempt 2 ALSO targets Server A with token-a.
  failServerA = false;
  const flushed = await h.send({ type: "flushNow" });
  assert.equal(flushed.queued, 0);
  assert.equal(serverAAttempts.length, 2);
  assert.equal(serverAAttempts[1].auth, "Bearer token-a");
  assert.equal(serverBAttempts.length, 0, "retained retry must stay pinned to Server A");
  assert.deepEqual(
    h.ingestCalls.map((c) => `${c.url}|${c.headers.Authorization}`),
    ["https://artex-a.example/api/traffic/ingest|Bearer token-a"]
  );
});

test("retained work adopts a replacement token for the same destination without sending another server's token", async () => {
  const attempts = [];
  const h = createHarness({
    serverUrl: "https://artex-a.example:443",
    token: "expired-jwt-a",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    onFetch: async (url, init, defaultFetch) => {
      if (url.endsWith("/api/traffic/ingest")) {
        attempts.push({ url, auth: init.headers?.Authorization });
        if (init.headers?.Authorization !== "Bearer fresh-jwt-a") {
          return { ok: false, status: 401, text: async () => "token expired", json: async () => ({}) };
        }
      }
      return defaultFetch(url, init);
    },
  });

  // Session 1 captures an exchange and Stop fails with HTTP 401 due to expired token.
  assert.equal((await h.send({ type: "start", label: "rot_tok" })).ok, true);
  emitCdpSimple(h.cdpEvent, 10, "r-1", "GET", "https://app.example.com/api/item1");
  await new Promise((r) => setTimeout(r, 20));
  await h.send({ type: "stop" });
  assert.equal(attempts.length, 1);
  assert.equal(attempts[0].auth, "Bearer expired-jwt-a");
  assert.equal((await h.send({ type: "getState" })).queued, 1);

  // 1. Different server B + token B saved -> retry MUST NOT send token B to Server A.
  h.store.serverUrl = "https://artex-b.example";
  h.store.token = "secret-jwt-b";
  const stillFailed = await h.send({ type: "flushNow" });
  assert.equal(stillFailed.queued, 1);
  assert.equal(attempts.length, 2);
  assert.equal(attempts[1].url, "https://artex-a.example:443/api/traffic/ingest");
  assert.equal(attempts[1].auth, "Bearer expired-jwt-a");

  // 2. Same canonical destination with empty token -> keeps using retained token (does not wipe it).
  h.store.serverUrl = "https://ARTEX-A.example/";
  h.store.token = "";
  await h.send({ type: "flushNow" });
  assert.equal(attempts.length, 3);
  assert.equal(attempts[2].auth, "Bearer expired-jwt-a");

  // 3. Same canonical destination (different casing/trailing slash/default port) with fresh token -> succeeds!
  h.store.serverUrl = "https://ARTEX-A.example/";
  h.store.token = "fresh-jwt-a";
  const recovered = await h.send({ type: "flushNow" });
  assert.equal(recovered.queued, 0);
  assert.equal(recovered.lastError, "");
  assert.equal(attempts.length, 4);
  assert.equal(attempts[3].url, "https://artex-a.example:443/api/traffic/ingest");
  assert.equal(attempts[3].auth, "Bearer fresh-jwt-a");

  // 4. Same replacement-token recovery also unblocks start() after a 401 failed stop.
  h.store.serverUrl = "https://artex-a.example:443";
  h.store.token = "expired-jwt-a";
  assert.equal((await h.send({ type: "start", label: "rot_tok2" })).ok, true);
  emitCdpSimple(h.cdpEvent, 10, "r-2", "GET", "https://app.example.com/api/item2");
  await new Promise((r) => setTimeout(r, 20));
  await h.send({ type: "stop" });
  assert.equal((await h.send({ type: "getState" })).queued, 1);

  h.store.serverUrl = "https://artex-a.example/";
  h.store.token = "fresh-jwt-a";
  const restarted = await h.send({ type: "start", label: "rot_tok3" });
  assert.equal(restarted.ok, true);
  assert.equal(h.ingestCalls.length, 2);
  assert.equal(h.ingestCalls[1].headers.Authorization, "Bearer fresh-jwt-a");
  assert.deepEqual(h.ingestCalls[1].body.exchanges.map((e) => e.url), ["https://app.example.com/api/item2"]);
  await h.send({ type: "stop" });
});

test("flushing retained work strips current config panel origin and ARTEX JWT before posting to previous destination", async () => {
  const h = createHarness({
    serverUrl: "https://panel-a.example.com",
    token: "jwt-panel-a-secret",
    allowedHosts: "*.example.com",
    redactHeaders: false,
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: ".example.com", path: "/", hostOnly: false, storeId: "0" }],
  });

  // Start capture on Server A with wildcard *.example.com and redactHeaders: false.
  assert.equal((await h.send({ type: "start", label: "panel_filter" })).ok, true);

  // Mid-capture, switch popup config to Server B (also under *.example.com) + JWT B.
  h.store.serverUrl = "https://panel-b.example.com";
  h.store.token = "jwt-panel-b-secret";

  // Capture: (1) request to Server B panel carrying JWT B, (2) target request carrying JWT B, (3) legitimate request.
  emitCdpSimple(h.cdpEvent, 10, "b-panel", "GET", "https://panel-b.example.com/api/tasks", {
    Authorization: "Bearer jwt-panel-b-secret",
  });
  emitCdpSimple(h.cdpEvent, 10, "b-jwt", "GET", "https://app.example.com/api/leak-b", {
    Authorization: "Bearer jwt-panel-b-secret",
  });
  emitCdpSimple(h.cdpEvent, 10, "ok-req", "GET", "https://app.example.com/api/safe", {
    Authorization: "Bearer target-app-token",
  });
  await new Promise((r) => setTimeout(r, 20));

  // Debugger detaches while exchanges are queued; retainedIngest pins destination to Server A.
  h.listeners.debuggerDetach({ tabId: 10 });
  await new Promise((r) => setTimeout(r, 10));

  // Flush retained work: must post ONLY to Server A and strip BOTH Server B panel traffic AND JWT B!
  const flushed = await h.send({ type: "flushNow" });
  assert.equal(flushed.queued, 0);
  assert.equal(flushed.dropped, 2);
  assert.equal(h.ingestCalls.length, 1);
  assert.equal(h.ingestCalls[0].url, "https://panel-a.example.com/api/traffic/ingest");
  assert.equal(h.ingestCalls[0].headers.Authorization, "Bearer jwt-panel-a-secret");
  assert.deepEqual(
    h.postedExchanges.map((e) => e.url),
    ["https://app.example.com/api/safe"]
  );
  const postedDump = JSON.stringify(h.ingestCalls);
  assert.equal(postedDump.includes("panel-b.example.com"), false, "Server B panel exchange must never be posted to A");
  assert.equal(postedDump.includes("jwt-panel-b-secret"), false, "Server B JWT must never be posted to A");
});

test("debugger detach during an in-flight manual flush retains ingest context for retries and clears it once idle work drains", async () => {
  // Part 1: In-flight manual flush fails after detach -> retainedIngest survives detach so retry targets A, not B.
  let gateFetch = true;
  let releaseFetch = null;
  let failA = true;
  const serverAAttempts = [];
  const serverBAttempts = [];

  const h = createHarness({
    serverUrl: "https://artex-a.example",
    token: "token-a",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    onFetch: async (url, init, defaultFetch) => {
      if (url === "https://artex-a.example/api/traffic/ingest") {
        serverAAttempts.push({ auth: init.headers?.Authorization, body: JSON.parse(init.body) });
        if (gateFetch) {
          gateFetch = false;
          await new Promise((resolve) => {
            releaseFetch = resolve;
          });
        }
        if (failA) {
          return { ok: false, status: 503, text: async () => "transient failure", json: async () => ({}) };
        }
      }
      if (url === "https://artex-b.example/api/traffic/ingest") {
        serverBAttempts.push({ auth: init.headers?.Authorization, body: JSON.parse(init.body) });
      }
      return defaultFetch(url, init);
    },
  });

  assert.equal((await h.send({ type: "start", label: "detach_inflight" })).ok, true);
  emitCdpSimple(h.cdpEvent, 10, "inf-1", "GET", "https://app.example.com/api/inflight");
  await new Promise((r) => setTimeout(r, 20));

  // Kick off manual flushNow; queue is spliced to length 0 while flushInFlight is active!
  const flushP = h.send({ type: "flushNow" });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(serverAAttempts.length, 1);
  assert.equal(typeof releaseFetch, "function");

  // Debugger detaches WHILE queue.length === 0, pending.size === 0, and flushInFlight !== null.
  h.listeners.debuggerDetach({ tabId: 10 });
  await new Promise((r) => setTimeout(r, 10));

  // Switch configured destination to Server B before the in-flight flush settles with 503.
  h.store.serverUrl = "https://artex-b.example";
  h.store.token = "token-b";

  releaseFetch();
  const afterFail = await flushP;
  assert.equal(afterFail.capturing, false);
  assert.equal(afterFail.queued, 1, "failed in-flight flush must re-queue exchange");

  // Retry via flushNow: retainedIngest survived detach during flushInFlight, so retry goes to A (not B)!
  failA = false;
  const afterRetry = await h.send({ type: "flushNow" });
  assert.equal(afterRetry.queued, 0);
  assert.equal(serverAAttempts.length, 2);
  assert.equal(serverAAttempts[1].auth, "Bearer token-a");
  assert.equal(serverBAttempts.length, 0, "retry after detach during flushInFlight must never leak to Server B");

  // Part 2: In-flight manual flush SUCCEEDS after detach -> idle state drains and clears retainedIngest cleanly.
  h.store.serverUrl = "https://artex-a.example";
  h.store.token = "token-a";
  gateFetch = true;
  releaseFetch = null;
  assert.equal((await h.send({ type: "start", label: "detach_inflight_ok" })).ok, true);
  emitCdpSimple(h.cdpEvent, 10, "inf-2", "GET", "https://app.example.com/api/inflight-ok");
  await new Promise((r) => setTimeout(r, 20));

  const flushOkP = h.send({ type: "flushNow" });
  await new Promise((r) => setTimeout(r, 15));
  h.listeners.debuggerDetach({ tabId: 10 });
  await new Promise((r) => setTimeout(r, 10));
  h.store.serverUrl = "https://artex-b.example";
  h.store.token = "token-b";
  releaseFetch();
  const afterOk = await flushOkP;
  assert.equal(afterOk.capturing, false);
  assert.equal(afterOk.queued, 0);

  // Starting a new capture on Server B succeeds immediately with zero stale calls to Server A.
  const countABeforeB = serverAAttempts.length;
  assert.equal((await h.send({ type: "start", label: "fresh_b" })).ok, true);
  emitCdpSimple(h.cdpEvent, 10, "b-1", "GET", "https://app.example.com/api/on-b");
  await new Promise((r) => setTimeout(r, 20));
  await h.send({ type: "stop" });
  assert.equal(serverAAttempts.length, countABeforeB);
  assert.equal(serverBAttempts.length, 1);
  assert.equal(serverBAttempts[0].auth, "Bearer token-b");
});

test("start drains pending accepted exchanges alongside retained queue work before replacing the previous owner", async () => {
  let gateBodyFor = "pending-1";
  let releaseBody = null;
  let failOld = false;

  const h = createHarness({
    serverUrl: "https://artex-old.example",
    token: "old-panel-jwt",
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [{ name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" }],
    onSendCommand: async (_target, method, params) => {
      if (method === "Network.getResponseBody" && params?.requestId === gateBodyFor) {
        gateBodyFor = "";
        await new Promise((resolve) => {
          releaseBody = resolve;
        });
        return { body: '{"pending":true}', base64Encoded: false };
      }
      return undefined;
    },
    onFetch: async (url, init, defaultFetch) => {
      if (url === "https://artex-old.example/api/traffic/ingest" && failOld) {
        return { ok: false, status: 503, text: async () => "old server busy", json: async () => ({}) };
      }
      return defaultFetch(url, init);
    },
  });

  // Part 1: Success path — 1 queued + 1 pending exchange when detach happens; start() waits for pending and flushes both to old server.
  assert.equal((await h.send({ type: "start", label: "sess_old" })).ok, true);
  assert.equal(h.attachCalls.length, 1);

  emitCdpSimple(h.cdpEvent, 10, "queued-1", "GET", "https://app.example.com/api/queued");
  await new Promise((r) => setTimeout(r, 20));
  emitCdpSimple(h.cdpEvent, 10, "pending-1", "GET", "https://app.example.com/api/pending");
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(typeof releaseBody, "function", "pending-1 should be awaiting Network.getResponseBody");

  h.listeners.debuggerDetach({ tabId: 10 });
  await new Promise((r) => setTimeout(r, 10));

  h.store.serverUrl = "https://artex-new.example";
  h.store.token = "new-panel-jwt";

  const startNewP = h.send({ type: "start", label: "sess_new" });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(h.attachCalls.length, 1, "start must wait for existing.pending before attaching new capture");

  releaseBody();
  const startedNew = await startNewP;
  assert.equal(startedNew.ok, true);
  assert.equal(h.attachCalls.length, 2);
  assert.equal(h.ingestCalls.length, 1);
  assert.equal(h.ingestCalls[0].url, "https://artex-old.example/api/traffic/ingest");
  assert.equal(h.ingestCalls[0].headers.Authorization, "Bearer old-panel-jwt");
  assert.deepEqual(
    h.ingestCalls[0].body.exchanges.map((e) => `${e.url}|${e.responseBody}`),
    [
      'https://app.example.com/api/queued|{"cdp":true}',
      'https://app.example.com/api/pending|{"pending":true}',
    ]
  );
  await h.send({ type: "stop" });

  // Part 2: Failure path — pending exchange resolves into queue, flush to old server fails -> start aborts keeping both exchanges intact.
  h.store.serverUrl = "https://artex-old.example";
  h.store.token = "old-panel-jwt";
  gateBodyFor = "pending-2";
  releaseBody = null;
  failOld = true;

  assert.equal((await h.send({ type: "start", label: "sess_old2" })).ok, true);
  const attachesBeforeRestart = h.attachCalls.length;
  emitCdpSimple(h.cdpEvent, 10, "queued-2", "GET", "https://app.example.com/api/queued2");
  await new Promise((r) => setTimeout(r, 20));
  emitCdpSimple(h.cdpEvent, 10, "pending-2", "GET", "https://app.example.com/api/pending2");
  await new Promise((r) => setTimeout(r, 15));
  h.listeners.debuggerDetach({ tabId: 10 });
  await new Promise((r) => setTimeout(r, 10));

  h.store.serverUrl = "https://artex-new.example";
  h.store.token = "new-panel-jwt";
  const failedRestartP = h.send({ type: "start", label: "sess_blocked" });
  await new Promise((r) => setTimeout(r, 15));
  releaseBody();
  const failedRestart = await failedRestartP;
  assert.equal(failedRestart.ok, false);
  assert.match(failedRestart.error, /Could not flush 2 retained queued/);
  assert.equal(h.attachCalls.length, attachesBeforeRestart, "must not replace owner or attach on flush failure");
  assert.equal((await h.send({ type: "getState" })).queued, 2);

  // Recovery succeeds and flushes both retained exchanges to old server.
  failOld = false;
  assert.equal((await h.send({ type: "start", label: "sess_recovered" })).ok, true);
  assert.deepEqual(
    h.ingestCalls.at(-1).body.exchanges.map((e) => e.url),
    ["https://app.example.com/api/queued2", "https://app.example.com/api/pending2"]
  );
  await h.send({ type: "stop" });
});

test("service-worker restart reports lost queued exchanges in lastError instead of silently resetting queued to 0", async () => {
  const sharedLocalStore = {
    serverUrl: "http://127.0.0.1:8787",
    token: "artex-panel-jwt-secret",
    allowedHosts: "app.example.com",
    redactHeaders: false,
    syncSession: true,
  };
  const sharedTabs = [
    { id: 10, url: "https://app.example.com/normal", incognito: false },
    { id: 20, url: "https://app.example.com/incog", incognito: true },
  ];

  // 1. Idle failed-stop with queued exchanges before SW restart.
  const failedStopSessionStore = {};
  const vm1 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: failedStopSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
    onFetch: async (url, init, defaultFetch) => {
      if (url.endsWith("/api/traffic/ingest")) {
        return { ok: false, status: 503, text: async () => "ingest offline", json: async () => ({}) };
      }
      return defaultFetch(url, init);
    },
  });
  assert.equal((await vm1.send({ type: "start", label: "lost_idle" })).ok, true);
  emitCdpSimple(vm1.cdpEvent, 10, "l1", "GET", "https://app.example.com/api/1");
  emitCdpSimple(vm1.cdpEvent, 10, "l2", "GET", "https://app.example.com/api/2");
  await new Promise((r) => setTimeout(r, 20));
  await vm1.send({ type: "stop" });
  assert.equal(failedStopSessionStore.jars.normal.capturing, false);
  assert.equal(failedStopSessionStore.jars.normal.queued, 2);

  // Restart VM: must stay idle with queued: 0 AND surface the lost count in lastError and persisted state!
  const vm2 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: failedStopSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const idleAfterRestart = await vm2.send({ type: "getState" });
  assert.equal(idleAfterRestart.capturing, false);
  assert.equal(idleAfterRestart.mode, "idle");
  assert.equal(idleAfterRestart.queued, 0);
  assert.match(idleAfterRestart.lastError, /Lost 2 queued exchanges after extension restart/);
  assert.match(idleAfterRestart.lastError, /HTTP 503/);
  assert.equal(failedStopSessionStore.jars.normal.queued, 0);
  assert.match(failedStopSessionStore.jars.normal.lastError, /Lost 2 queued exchanges after extension restart/);

  // 2. Incognito-only idle queue loss before SW restart surfaces on jars.incognito and top-level storage.
  const incogLossStore = {
    jars: {
      normal: { jar: "normal", capturing: false, mode: "idle", queued: 0, lastError: "" },
      incognito: { jar: "incognito", capturing: false, mode: "idle", queued: 1, lastError: "" },
    },
  };
  const vmIncog = createHarness({
    localStore: sharedLocalStore,
    sessionStore: incogLossStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const incogState = await vmIncog.send({ type: "getState", jar: "incognito" });
  assert.equal(incogState.capturing, false);
  assert.equal(incogState.queued, 0);
  assert.equal(incogState.lastError, "Lost 1 queued exchange after extension restart");
  assert.equal(incogLossStore.lastError, "Lost 1 queued exchange after extension restart");
  assert.equal(incogLossStore.jars.incognito.queued, 0);

  // 3. Restored active webRequest fallback with queued exchanges before SW restart reports the loss in lastError.
  const wrLossStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "wr_loss",
        capturing: true,
        mode: "webRequest",
        tabId: 10,
        allowedHosts: ["app.example.com"],
        partitionScheme: "https:",
        partitionHost: "app.example.com",
        redactHeaders: false,
        syncSession: false,
        syncEpoch: 1,
        sessionSynced: false,
        syncedCookieCount: 0,
        syncedTokenHeaders: [],
        lastSyncAt: "",
        lastSyncError: "",
        ingested: 4,
        failed: 0,
        dropped: 0,
        queued: 3,
        lastError: "",
      },
      incognito: { jar: "incognito", capturing: false, mode: "idle", queued: 0, lastError: "" },
    },
  };
  const vmWr = createHarness({
    localStore: sharedLocalStore,
    sessionStore: wrLossStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const wrState = await vmWr.send({ type: "getState" });
  assert.equal(wrState.capturing, true);
  assert.equal(wrState.mode, "webRequest");
  assert.equal(wrState.queued, 0);
  assert.equal(wrState.ingested, 4);
  assert.equal(wrState.lastError, "Lost 3 queued exchanges after extension restart");
  assert.equal(wrLossStore.jars.normal.queued, 0);
  assert.equal(wrLossStore.jars.normal.lastError, "Lost 3 queued exchanges after extension restart");
  await vmWr.send({ type: "stop" });

  // 4. Non-restorable active debugger session with queued exchanges before SW restart revokes session and reports loss.
  const dbgLossStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "dbg_loss",
        capturing: true,
        mode: "debugger",
        tabId: 10,
        allowedHosts: ["app.example.com"],
        syncSession: true,
        queued: 2,
        lastError: "",
      },
      incognito: { jar: "incognito", capturing: false, mode: "idle", queued: 0, lastError: "" },
    },
  };
  const vmDbg = createHarness({
    localStore: sharedLocalStore,
    sessionStore: dbgLossStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const dbgState = await vmDbg.send({ type: "getState" });
  assert.equal(dbgState.capturing, false);
  assert.equal(dbgState.mode, "idle");
  assert.equal(dbgState.queued, 0);
  assert.equal(dbgState.lastError, "Lost 2 queued exchanges after extension restart");
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(vmDbg.sessionDeletes.length, 1);
  assert.equal(vmDbg.sessionDeletes[0].url, "http://127.0.0.1:8787/api/traffic/sessions/dbg_loss");
});

test("session sync and revocation stay pinned to capture destination without leaking switched server origin or token", async () => {
  const h = createHarness({
    serverUrl: "https://panel-a.example.com",
    token: "jwt-panel-a-secret",
    allowedHosts: "*.example.com",
    syncSession: true,
    tabs: [{ id: 10, url: "https://app.example.com/home", incognito: false }],
    cookies: [
      { name: "sid", value: "app-cookie-val", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "panel_a_sid", value: "panel-a-cookie", domain: "panel-a.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "panel_b_sid", value: "panel-b-cookie-secret", domain: "panel-b.example.com", path: "/", hostOnly: true, storeId: "0" },
      {
        name: "part_panel_b",
        value: "panel-b-part-secret",
        domain: "app.example.com",
        path: "/",
        hostOnly: true,
        partitionKey: { topLevelSite: "https://panel-b.example.com" },
        storeId: "0",
      },
      { name: "jwt_b_cookie", value: "jwt-panel-b-secret", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
    ],
  });

  // Start capture against Server A.
  const started = await h.send({ type: "start", label: "pin_sess" });
  assert.equal(started.ok, true);
  assert.equal(h.sessionPosts.length, 1);
  assert.equal(h.sessionPosts[0].url, "https://panel-a.example.com/api/traffic/sessions");
  assert.equal(h.sessionPosts[0].headers.Authorization, "Bearer jwt-panel-a-secret");

  // Switch popup settings mid-capture to Server B + Token B.
  h.store.serverUrl = "https://panel-b.example.com";
  h.store.token = "jwt-panel-b-secret";

  // Emit target traffic alongside traffic to Server B's panel and a request carrying Server B's JWT.
  emitCdpSimple(h.cdpEvent, 10, "ok-1", "GET", "https://app.example.com/api/me", {
    Authorization: "Bearer target-app-tok",
  });
  emitCdpSimple(h.cdpEvent, 10, "panel-b-1", "GET", "https://panel-b.example.com/api/tasks", {
    Authorization: "Bearer panel-b-session-tok",
  });
  emitCdpSimple(h.cdpEvent, 10, "leak-b-jwt", "GET", "https://app.example.com/api/leak", {
    "X-CSRF-Token": "jwt-panel-b-secret",
  });
  await new Promise((r) => setTimeout(r, 20));

  // syncNow must POST ONLY to Server A with Token A, excluding Server B's cookies, origin, and JWT!
  const syncRes = await h.send({ type: "syncNow" });
  assert.equal(syncRes.ok, true);
  assert.equal(h.sessionPosts.length, 2);
  assert.equal(h.sessionPosts[1].url, "https://panel-a.example.com/api/traffic/sessions");
  assert.equal(h.sessionPosts[1].headers.Authorization, "Bearer jwt-panel-a-secret");
  assert.deepEqual(
    h.sessionPosts[1].body.cookies.map((c) => `${c.name}=${c.value}`),
    ["sid=app-cookie-val"],
    "Server B panel cookies, partitioned cookies, and JWT cookies must never leak to Server A"
  );
  assert.deepEqual(
    h.sessionPosts[1].body.tokens.map((t) => `${t.host}|${t.name}=${t.value}`),
    ["app.example.com|Authorization=Bearer target-app-tok"],
    "Server B panel origin tokens and Server B JWT must never leak to Server A"
  );

  // Stop must DELETE ONLY from Server A with Token A (never Server B!).
  await h.send({ type: "stop" });
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "https://panel-a.example.com/api/traffic/sessions/pin_sess");
  assert.equal(h.sessionDeletes[0].headers.Authorization, "Bearer jwt-panel-a-secret");
  assert.equal(
    h.allFetches.some((f) => f.url.includes("panel-b.example.com")),
    false,
    "session sync and revocation must never hit Server B"
  );
  const latestPostDump = JSON.stringify(h.sessionPosts[1]);
  assert.equal(latestPostDump.includes("jwt-panel-b-secret"), false);
  assert.equal(latestPostDump.includes("panel-b.example.com"), false);
  assert.equal(latestPostDump.includes("panel-b-cookie-secret"), false);
  assert.equal(latestPostDump.includes("panel-b-part-secret"), false);
  assert.equal(latestPostDump.includes("panel-b-session-tok"), false);

  // Debugger detach after mid-capture settings switch also revokes ONLY at pinned Server A with Token A.
  h.store.serverUrl = "https://panel-a.example.com";
  h.store.token = "jwt-panel-a-secret";
  assert.equal((await h.send({ type: "start", label: "pin_detach" })).ok, true);
  h.store.serverUrl = "https://panel-b.example.com";
  h.store.token = "jwt-panel-b-secret";
  h.listeners.debuggerDetach({ tabId: 10 });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(h.sessionDeletes.length, 2);
  assert.equal(h.sessionDeletes[1].url, "https://panel-a.example.com/api/traffic/sessions/pin_detach");
  assert.equal(h.sessionDeletes[1].headers.Authorization, "Bearer jwt-panel-a-secret");
  assert.equal(
    h.allFetches.some((f) => f.url.includes("panel-b.example.com")),
    false,
    "debugger detach revocation must never target Server B"
  );

  // SW restart after settings switched from Server A to Server B must not send Token B to A or revoke B.
  const restartSessionStore = {};
  const restartLocalStore = {
    serverUrl: "https://panel-a.example.com",
    token: "jwt-panel-a-secret",
    allowedHosts: "app.example.com",
    redactHeaders: false,
    syncSession: true,
  };
  const sharedTabs = [{ id: 10, url: "https://app.example.com/home", incognito: false }];
  const vm1 = createHarness({
    localStore: restartLocalStore,
    sessionStore: restartSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
    attachFailCount: 1,
  });
  assert.equal((await vm1.send({ type: "start", label: "pin_sw" })).ok, true);
  assert.equal(restartSessionStore.jars.normal.serverUrl, "https://panel-a.example.com");
  assert.equal(JSON.stringify(restartSessionStore).includes("jwt-panel-a-secret"), false, "token must never be in chrome.storage.session");

  restartLocalStore.serverUrl = "https://panel-b.example.com";
  restartLocalStore.token = "jwt-panel-b-secret";
  const vm2 = createHarness({
    localStore: restartLocalStore,
    sessionStore: restartSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const stAfterSwitch = await vm2.send({ type: "getState" });
  assert.equal(stAfterSwitch.capturing, false);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(vm2.allFetches.length, 0, "restart with switched server must not send Token B to A or revoke on B");
});

test("session sync and revocation adopt a replacement token for the same canonical destination", async () => {
  const h = createHarness({
    serverUrl: "https://artex-a.example:443",
    token: "token-a1",
    syncSession: true,
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [
      { name: "sid", value: "s1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "old_jwt", value: "token-a1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "new_jwt", value: "token-a2", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
    ],
  });

  // Start capture on Server A with token-a1.
  assert.equal((await h.send({ type: "start", label: "rot_sess" })).ok, true);
  assert.equal(h.sessionPosts.length, 1);
  assert.equal(h.sessionPosts[0].url, "https://artex-a.example:443/api/traffic/sessions");
  assert.equal(h.sessionPosts[0].headers.Authorization, "Bearer token-a1");

  // Rotate token to token-a2 for the SAME canonical Server A (different casing, trailing slash, default port).
  h.store.serverUrl = "https://ARTEX-A.example/";
  h.store.token = "token-a2";

  const syncRes = await h.send({ type: "syncNow" });
  assert.equal(syncRes.ok, true);
  assert.equal(h.sessionPosts.length, 2);
  assert.equal(h.sessionPosts[1].url, "https://artex-a.example:443/api/traffic/sessions");
  assert.equal(h.sessionPosts[1].headers.Authorization, "Bearer token-a2");
  assert.deepEqual(
    h.sessionPosts[1].body.cookies.map((c) => c.name),
    ["sid"],
    "both old and rotated ARTEX tokens must be excluded from synced cookies"
  );

  // Stop uses replacement token-a2 against Server A.
  await h.send({ type: "stop" });
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "https://artex-a.example:443/api/traffic/sessions/rot_sess");
  assert.equal(h.sessionDeletes[0].headers.Authorization, "Bearer token-a2");

  // Verify updated owner.token persists if settings later switch to Server B before stop:
  // start with token-a1 -> rotate to token-a2 + syncNow -> switch to Server B (token-b) -> stop uses token-a2 against A!
  h.store.serverUrl = "https://artex-a.example:443";
  h.store.token = "token-a1";
  assert.equal((await h.send({ type: "start", label: "rot_then_switch" })).ok, true);
  h.store.serverUrl = "https://ARTEX-A.example/";
  h.store.token = "token-a2";
  assert.equal((await h.send({ type: "syncNow" })).ok, true);
  assert.equal(h.sessionPosts.at(-1).headers.Authorization, "Bearer token-a2");

  h.store.serverUrl = "https://artex-b.example";
  h.store.token = "token-b";
  await h.send({ type: "stop" });
  assert.equal(h.sessionDeletes.length, 2);
  assert.equal(h.sessionDeletes[1].url, "https://artex-a.example:443/api/traffic/sessions/rot_then_switch");
  assert.equal(h.sessionDeletes[1].headers.Authorization, "Bearer token-a2");
  assert.equal(h.allFetches.some((f) => f.url.includes("artex-b.example")), false);
});

test("queue-loss notice persists across consecutive service-worker restarts until a new capture starts", async () => {
  const sharedLocalStore = {
    serverUrl: "http://127.0.0.1:8787",
    token: "artex-panel-jwt-secret",
    allowedHosts: "app.example.com",
    redactHeaders: false,
    syncSession: true,
  };
  const sharedSessionStore = {};
  const sharedTabs = [{ id: 10, url: "https://app.example.com/normal", incognito: false }];

  // Initial VM: capture 2 exchanges and fail Stop so queued: 2 is persisted.
  const vm1 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
    onFetch: async (url, init, defaultFetch) => {
      if (url.endsWith("/api/traffic/ingest")) {
        return { ok: false, status: 503, text: async () => "ingest offline", json: async () => ({}) };
      }
      return defaultFetch(url, init);
    },
  });
  assert.equal((await vm1.send({ type: "start", label: "loss_twice" })).ok, true);
  emitCdpSimple(vm1.cdpEvent, 10, "q1", "GET", "https://app.example.com/api/1");
  emitCdpSimple(vm1.cdpEvent, 10, "q2", "GET", "https://app.example.com/api/2");
  await new Promise((r) => setTimeout(r, 20));
  await vm1.send({ type: "stop" });
  assert.equal(sharedSessionStore.jars.normal.capturing, false);
  assert.equal(sharedSessionStore.jars.normal.queued, 2);

  // Restart #1: reports Lost 2 queued exchanges and persists queued: 0 with lastError set.
  const vm2 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const afterRestart1 = await vm2.send({ type: "getState" });
  assert.equal(afterRestart1.capturing, false);
  assert.equal(afterRestart1.queued, 0);
  assert.match(afterRestart1.lastError, /^Lost 2 queued exchanges after extension restart/);
  assert.equal(sharedSessionStore.jars.normal.queued, 0);
  assert.equal(sharedSessionStore.jars.normal.lastError, afterRestart1.lastError);

  // Restart #2: fresh VM using persisted sessionStore MUST still surface the exact same notice without spurious writes!
  const vm3 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const afterRestart2 = await vm3.send({ type: "getState" });
  assert.equal(afterRestart2.capturing, false);
  assert.equal(afterRestart2.queued, 0);
  assert.equal(afterRestart2.lastError, afterRestart1.lastError);
  assert.equal(vm3.sessionStorageWrites.length, 0, "restoring an already-saved loss notice must not trigger spurious writes");

  // Starting a fresh capture clears the notice both in live state and persisted storage.
  assert.equal((await vm3.send({ type: "start", label: "fresh_capture" })).ok, true);
  const afterFreshStart = await vm3.send({ type: "getState" });
  assert.equal(afterFreshStart.capturing, true);
  assert.equal(afterFreshStart.lastError, "");
  assert.equal(sharedSessionStore.jars.normal.lastError, "");
  await vm3.send({ type: "stop" });

  // Restart #3 after clean stop confirms the cleared notice does not return.
  const vm4 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const afterCleanRestart = await vm4.send({ type: "getState" });
  assert.equal(afterCleanRestart.capturing, false);
  assert.equal(afterCleanRestart.queued, 0);
  assert.equal(afterCleanRestart.lastError, "");
});

test("replacing the ARTEX submission token preserves prior token exclusions across subsequent syncs and traffic capture", async () => {
  const h = createHarness({
    serverUrl: "https://artex-a.example:443",
    token: "artex-token-t1",
    redactHeaders: false,
    syncSession: true,
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [
      { name: "sid", value: "ordinary-cookie", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "t1_cookie", value: "artex-token-t1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "t2_cookie", value: "artex-token-t2", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
    ],
  });

  // Start CDP capture with T1.
  assert.equal((await h.send({ type: "start", label: "keep_t1_excl" })).ok, true);
  assert.equal(h.sessionPosts.length, 1);
  assert.equal(h.sessionPosts[0].headers.Authorization, "Bearer artex-token-t1");

  // Rotate to T2 for the SAME canonical server.
  h.store.serverUrl = "https://ARTEX-A.example/";
  h.store.token = "artex-token-t2";

  // syncNow #1 adopts T2 as owner.token and excludes BOTH T1 and T2 cookies.
  const sync1 = await h.send({ type: "syncNow" });
  assert.equal(sync1.ok, true);
  assert.equal(h.sessionPosts.length, 2);
  assert.equal(h.sessionPosts[1].headers.Authorization, "Bearer artex-token-t2");
  assert.deepEqual(
    h.sessionPosts[1].body.cookies.map((c) => `${c.name}=${c.value}`),
    ["sid=ordinary-cookie"],
    "syncNow #1 must exclude both T1 and T2 cookies"
  );

  // After T2 has replaced owner.token: emit an in-scope request carrying T1 in Authorization,
  // an in-scope request carrying T1 in ExtraInfo Cookie, and an ordinary in-scope request.
  emitCdpSimple(h.cdpEvent, 10, "leak-t1-auth", "GET", "https://app.example.com/api/leak-t1", {
    Authorization: "Bearer artex-token-t1",
    "X-CSRF-Token": "dropped-with-t1",
  });
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "leak-t1-extra",
    request: { method: "GET", url: "https://app.example.com/api/leak-t1-extra", headers: { "X-Api-Key": "dropped-extra" } },
  });
  h.cdpEvent(10, "Network.requestWillBeSentExtraInfo", {
    requestId: "leak-t1-extra",
    headers: { Cookie: "artex_jwt=artex-token-t1" },
  });
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "leak-t1-extra",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  h.cdpEvent(10, "Network.responseReceivedExtraInfo", {
    requestId: "leak-t1-extra",
    headers: { "content-type": "application/json" },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "leak-t1-extra" });

  emitCdpSimple(h.cdpEvent, 10, "ok-req", "GET", "https://app.example.com/api/ok", {
    Authorization: "Bearer target-app-token",
  });
  await new Promise((r) => setTimeout(r, 25));

  // syncNow #2 MUST still exclude BOTH the T1 cookie AND T1 token header, while keeping ordinary cookie/token.
  const sync2 = await h.send({ type: "syncNow" });
  assert.equal(sync2.ok, true);
  assert.equal(h.sessionPosts.length, 3);
  assert.equal(h.sessionPosts[2].headers.Authorization, "Bearer artex-token-t2");
  assert.deepEqual(
    h.sessionPosts[2].body.cookies.map((c) => `${c.name}=${c.value}`),
    ["sid=ordinary-cookie"],
    "syncNow #2 must STILL exclude T1 cookie after owner.token rotated to T2"
  );
  assert.deepEqual(
    h.sessionPosts[2].body.tokens.map((t) => `${t.name}=${t.value}`),
    ["Authorization=Bearer target-app-token"],
    "syncNow #2 must exclude T1-carrying request tokens while preserving ordinary tokens"
  );

  // Queue an exchange carrying T3 before T3 is configured, then rotate T2 -> T3 -> T4
  // so T3 is a replaced intermediate token (neither owner.token nor cfg.token) when Stop flushes!
  emitCdpSimple(h.cdpEvent, 10, "queued-t3-later", "GET", "https://app.example.com/api/queued-later-t3", {
    "X-CSRF-Token": "artex-token-t3",
  });
  await new Promise((r) => setTimeout(r, 25));
  h.store.token = "artex-token-t3";
  assert.equal((await h.send({ type: "syncNow" })).ok, true);
  assert.equal(h.sessionPosts.at(-1).headers.Authorization, "Bearer artex-token-t3");
  assert.deepEqual(
    h.sessionPosts.at(-1).body.tokens.map((t) => `${t.name}=${t.value}`),
    ["Authorization=Bearer target-app-token"],
    "previously observed token matching newly rotated T3 must be excluded on syncNow #3"
  );
  h.store.token = "artex-token-t4";
  assert.equal((await h.send({ type: "syncNow" })).ok, true);
  assert.equal(h.sessionPosts.at(-1).headers.Authorization, "Bearer artex-token-t4");

  // Stop flushes ONLY the ordinary request to /api/traffic/ingest with T4;
  // T1 requests were dropped at capture time and the queued T3 request is stripped by flushOnce!
  await h.send({ type: "stop" });
  assert.equal(h.ingestCalls.length, 1);
  assert.equal(h.ingestCalls[0].headers.Authorization, "Bearer artex-token-t4");
  assert.deepEqual(
    h.postedExchanges.map((e) => e.url),
    ["https://app.example.com/api/ok"]
  );
  const postedDump = JSON.stringify(h.postedExchanges);
  assert.equal(postedDump.includes("artex-token-t1"), false, "T1 must never appear in posted exchanges");
  assert.equal(postedDump.includes("artex-token-t2"), false, "T2 must never appear in posted exchanges");
  assert.equal(postedDump.includes("artex-token-t3"), false, "replaced T3 must be stripped by flushOnce");
  assert.equal(postedDump.includes("artex-token-t4"), false, "T4 must never appear in posted exchanges");
  const sessionDump = JSON.stringify(h.sessionStorageWrites);
  assert.equal(sessionDump.includes("artex-token-t1"), false, "excludedTokens must never be persisted to storage");
  assert.equal(sessionDump.includes("artex-token-t2"), false, "excludedTokens must never be persisted to storage");
  assert.equal(sessionDump.includes("artex-token-t3"), false, "excludedTokens must never be persisted to storage");
  assert.equal(sessionDump.includes("artex-token-t4"), false, "excludedTokens must never be persisted to storage");

  // Also verify webRequest fallback mode preserves T1 exclusion after rotating T1 -> T2.
  const hWr = createHarness({
    serverUrl: "https://artex-a.example:443",
    token: "wr-token-t1",
    redactHeaders: false,
    syncSession: true,
    attachFailCount: 1,
    tabs: [{ id: 10, url: "https://app.example.com/", incognito: false }],
    cookies: [
      { name: "sid", value: "wr-ok-cookie", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
      { name: "old_wr_jwt", value: "wr-token-t1", domain: "app.example.com", path: "/", hostOnly: true, storeId: "0" },
    ],
  });
  const wrStart = await hWr.send({ type: "start", label: "wr_t1_excl" });
  assert.equal(wrStart.ok, true);
  assert.equal(wrStart.mode, "webRequest");

  hWr.store.token = "wr-token-t2";
  assert.equal((await hWr.send({ type: "syncNow" })).ok, true);

  hWr.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-leak-t1",
    tabId: 10,
    method: "GET",
    url: "https://app.example.com/api/wr-leak",
    requestHeaders: [{ name: "Authorization", value: "Bearer wr-token-t1" }],
  });
  hWr.listeners.webRequest.onCompleted({
    requestId: "wr-leak-t1",
    tabId: 10,
    statusCode: 200,
    responseHeaders: [],
  });
  hWr.listeners.webRequest.onBeforeSendHeaders({
    requestId: "wr-ok",
    tabId: 10,
    method: "GET",
    url: "https://app.example.com/api/wr-ok",
    requestHeaders: [{ name: "Authorization", value: "Bearer wr-app-token" }],
  });
  hWr.listeners.webRequest.onCompleted({
    requestId: "wr-ok",
    tabId: 10,
    statusCode: 200,
    responseHeaders: [{ name: "Content-Type", value: "application/json" }],
  });

  assert.equal((await hWr.send({ type: "syncNow" })).ok, true);
  assert.deepEqual(
    hWr.sessionPosts.at(-1).body.cookies.map((c) => c.name),
    ["sid"]
  );
  assert.deepEqual(
    hWr.sessionPosts.at(-1).body.tokens.map((t) => `${t.name}=${t.value}`),
    ["Authorization=Bearer wr-app-token"]
  );
  await hWr.send({ type: "stop" });
  assert.deepEqual(
    hWr.postedExchanges.map((e) => e.url),
    ["https://app.example.com/api/wr-ok"]
  );
  assert.equal(JSON.stringify(hWr.ingestCalls).includes("wr-token-t1"), false);
});

test("service-worker restart preserves unrevoked stale-session reference across restarts and revokes once server settings return", async () => {
  const sharedLocalStore = {
    serverUrl: "https://panel-a.example.com",
    token: "token-a-secret",
    allowedHosts: "app.example.com",
    redactHeaders: false,
    syncSession: true,
  };
  const sharedSessionStore = {};
  const sharedTabs = [{ id: 10, url: "https://app.example.com/home", incognito: false }];

  // Start webRequest capture with syncSession: true on Server A (label: "acct_a").
  const vm1 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
    attachFailCount: 1,
  });
  const started = await vm1.send({ type: "start", label: "acct_a" });
  assert.equal(started.ok, true);
  assert.equal(started.mode, "webRequest");
  assert.equal(vm1.sessionPosts.length, 1);
  assert.equal(vm1.sessionPosts[0].url, "https://panel-a.example.com/api/traffic/sessions");

  // Switch popup config to Server B + Token B before SW restart #1.
  sharedLocalStore.serverUrl = "https://panel-b.example.com";
  sharedLocalStore.token = "token-b-secret";

  // Restart #1: must NOT send Token B to Server A, must warn naming acct_a & Server A,
  // and must retain non-secret staleSyncServerUrl / staleSyncLabel with zero secrets in storage.
  const vm2 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const state1 = await vm2.send({ type: "getState" });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(vm2.allFetches.length, 0, "must never send Server B token to Server A or revoke on Server B");
  assert.equal(state1.capturing, false);
  assert.equal(state1.mode, "idle");
  assert.match(state1.lastError, /acct_a/);
  assert.match(state1.lastError, /https:\/\/panel-a\.example\.com/);
  assert.equal(state1.jars.normal.staleSyncServerUrl, "https://panel-a.example.com");
  assert.equal(state1.jars.normal.staleSyncLabel, "acct_a");
  assert.equal(sharedSessionStore.jars.normal.staleSyncServerUrl, "https://panel-a.example.com");
  assert.equal(sharedSessionStore.jars.normal.staleSyncLabel, "acct_a");
  assert.equal(sharedSessionStore.jars.normal.serverUrl, "");
  assert.equal(sharedSessionStore.jars.normal.syncSession, false);
  const dump1 = JSON.stringify(sharedSessionStore);
  assert.equal(dump1.includes("token-a-secret"), false, "token A must never be persisted to session storage");
  assert.equal(dump1.includes("token-b-secret"), false, "token B must never be persisted to session storage");

  // Restart #2 still pointing to Server B: notice & stale reference remain preserved with ZERO redundant writes.
  const vm3 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const state2 = await vm3.send({ type: "getState" });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(vm3.allFetches.length, 0);
  assert.equal(vm3.sessionStorageWrites.length, 0, "unchanged stale-sync reference must not trigger redundant writes");
  assert.equal(state2.lastError, state1.lastError);
  assert.equal(state2.jars.normal.staleSyncServerUrl, "https://panel-a.example.com");
  assert.equal(state2.jars.normal.staleSyncLabel, "acct_a");

  // Switch localStore back to Server A + Token A and Restart #3:
  // DELETE /api/traffic/sessions/acct_a IS sent to Server A with Token A, and staleSync fields + notice clear!
  sharedLocalStore.serverUrl = "https://panel-a.example.com";
  sharedLocalStore.token = "token-a-secret";
  const vm4 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: sharedSessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const state3 = await vm4.send({ type: "getState" });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(vm4.sessionDeletes.length, 1);
  assert.equal(vm4.sessionDeletes[0].url, "https://panel-a.example.com/api/traffic/sessions/acct_a");
  assert.equal(vm4.sessionDeletes[0].headers.Authorization, "Bearer token-a-secret");
  assert.equal(state3.lastError, "");
  assert.equal(state3.jars.normal.staleSyncServerUrl, "");
  assert.equal(state3.jars.normal.staleSyncLabel, "");
  assert.equal(sharedSessionStore.jars.normal.staleSyncServerUrl, "");
  assert.equal(sharedSessionStore.jars.normal.staleSyncLabel, "");
  assert.equal(sharedSessionStore.jars.normal.lastError, "");

  // Combined queue-loss + unrevoked stale-sync notice keeps the "Lost " prefix across restarts
  // and strips only the stale-sync suffix once revoked on Server A.
  const combinedStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "acct_combo",
        capturing: true,
        mode: "webRequest",
        tabId: 10,
        allowedHosts: ["app.example.com"],
        serverUrl: "https://panel-a.example.com",
        syncSession: true,
        queued: 2,
        lastError: "",
      },
      incognito: { jar: "incognito", capturing: false, mode: "idle", queued: 0, lastError: "" },
    },
  };
  sharedLocalStore.serverUrl = "https://panel-b.example.com";
  sharedLocalStore.token = "token-b-secret";
  const vmCombo1 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: combinedStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const combo1 = await vmCombo1.send({ type: "getState" });
  assert.equal(combo1.lastError.startsWith("Lost 2 queued exchanges after extension restart"), true);
  assert.match(combo1.lastError, /acct_combo/);
  assert.match(combo1.lastError, /https:\/\/panel-a\.example\.com/);
  assert.equal(combinedStore.jars.normal.staleSyncServerUrl, "https://panel-a.example.com");
  assert.equal(combinedStore.jars.normal.staleSyncLabel, "acct_combo");

  // Switching back to Server A and calling disconnectSession (without restarting SW) revokes the stale session,
  // clears staleSync fields, and preserves the "Lost 2 queued exchanges..." notice!
  sharedLocalStore.serverUrl = "https://panel-a.example.com";
  sharedLocalStore.token = "token-a-secret";
  const disc = await vmCombo1.send({ type: "disconnectSession" });
  assert.equal(disc.ok, true);
  assert.equal(vmCombo1.sessionDeletes.length, 1);
  assert.equal(vmCombo1.sessionDeletes[0].url, "https://panel-a.example.com/api/traffic/sessions/acct_combo");
  assert.equal(vmCombo1.sessionDeletes[0].headers.Authorization, "Bearer token-a-secret");
  const afterDisc = await vmCombo1.send({ type: "getState" });
  assert.equal(afterDisc.jars.normal.staleSyncServerUrl, "");
  assert.equal(afterDisc.jars.normal.staleSyncLabel, "");
  assert.equal(afterDisc.lastError, "Lost 2 queued exchanges after extension restart");
  assert.equal(combinedStore.jars.normal.staleSyncServerUrl, "");
  assert.equal(combinedStore.jars.normal.staleSyncLabel, "");
  assert.equal(combinedStore.jars.normal.lastError, "Lost 2 queued exchanges after extension restart");
});

test("service-worker restore keeps stale-session reference and warning until DELETE succeeds", async () => {
  const sharedLocalStore = {
    serverUrl: "https://panel-a.example.com",
    token: "token-a-secret",
    allowedHosts: "app.example.com",
    redactHeaders: false,
    syncSession: true,
  };
  const sharedTabs = [{ id: 10, url: "https://app.example.com/home", incognito: false }];

  // Part 1: Torn-down active capture whose DELETE returns HTTP 503 preserves stale ref & warning,
  // then a subsequent restart retries DELETE and clears only once DELETE returns 200.
  const tornDownStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "acct_503",
        capturing: true,
        mode: "debugger",
        tabId: 10,
        allowedHosts: ["app.example.com"],
        serverUrl: "https://panel-a.example.com",
        syncSession: true,
        queued: 0,
        lastError: "",
      },
      incognito: { jar: "incognito", capturing: false, mode: "idle", queued: 0, lastError: "" },
    },
  };

  let deleteStatus = 503;
  const deleteAttempts = [];
  const onFetch = async (url, init, defaultFetch) => {
    if (url.includes("/api/traffic/sessions/") && (init.method || "").toUpperCase() === "DELETE") {
      deleteAttempts.push({ url, auth: init.headers?.Authorization, status: deleteStatus });
      if (deleteStatus === 503) {
        return { ok: false, status: 503, text: async () => "temporarily unavailable", json: async () => ({}) };
      }
      if (deleteStatus === 404) {
        return { ok: false, status: 404, text: async () => "not found", json: async () => ({}) };
      }
      return defaultFetch(url, init);
    }
    return defaultFetch(url, init);
  };

  // Restart #1: torn-down active capture gets HTTP 503 on DELETE -> must preserve stale ref & warning!
  const vm1 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: tornDownStore,
    tabs: sharedTabs,
    withTabsGet: true,
    onFetch,
  });
  const st1 = await vm1.send({ type: "getState" });
  assert.equal(deleteAttempts.length, 1);
  assert.equal(deleteAttempts[0].url, "https://panel-a.example.com/api/traffic/sessions/acct_503");
  assert.equal(st1.capturing, false);
  assert.equal(st1.jars.normal.staleSyncServerUrl, "https://panel-a.example.com");
  assert.equal(st1.jars.normal.staleSyncLabel, "acct_503");
  assert.match(st1.lastError, /acct_503/);
  assert.match(st1.lastError, /https:\/\/panel-a\.example\.com/);
  assert.equal(tornDownStore.jars.normal.staleSyncServerUrl, "https://panel-a.example.com");
  assert.equal(tornDownStore.jars.normal.staleSyncLabel, "acct_503");
  assert.match(tornDownStore.jars.normal.lastError, /acct_503/);

  // Restart #2: still HTTP 503 on idle stale ref -> retries DELETE and STILL keeps stale ref & warning!
  const vm2 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: tornDownStore,
    tabs: sharedTabs,
    withTabsGet: true,
    onFetch,
  });
  const st2 = await vm2.send({ type: "getState" });
  assert.equal(deleteAttempts.length, 2);
  assert.equal(st2.jars.normal.staleSyncServerUrl, "https://panel-a.example.com");
  assert.equal(st2.jars.normal.staleSyncLabel, "acct_503");
  assert.equal(st2.lastError, st1.lastError);
  assert.equal(vm2.sessionStorageWrites.length, 0, "unchanged 503 preservation must not churn session storage");

  // Restart #3: DELETE now returns HTTP 200 -> clears stale ref & warning!
  deleteStatus = 200;
  const vm3 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: tornDownStore,
    tabs: sharedTabs,
    withTabsGet: true,
    onFetch,
  });
  const st3 = await vm3.send({ type: "getState" });
  assert.equal(deleteAttempts.length, 3);
  assert.equal(vm3.sessionDeletes.length, 1);
  assert.equal(st3.jars.normal.staleSyncServerUrl, "");
  assert.equal(st3.jars.normal.staleSyncLabel, "");
  assert.equal(st3.lastError, "");
  assert.equal(tornDownStore.jars.normal.staleSyncServerUrl, "");
  assert.equal(tornDownStore.jars.normal.staleSyncLabel, "");
  assert.equal(tornDownStore.jars.normal.lastError, "");

  // Part 2: HTTP 404 on DELETE is also treated as already revoked and clears the stale ref.
  deleteStatus = 404;
  const store404 = {
    jars: {
      normal: {
        jar: "normal",
        capturing: false,
        mode: "idle",
        staleSyncServerUrl: "https://panel-a.example.com",
        staleSyncLabel: "gone_404",
        queued: 0,
        lastError: "",
      },
      incognito: { jar: "incognito", capturing: false, mode: "idle", queued: 0, lastError: "" },
    },
  };
  const vm404 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: store404,
    tabs: sharedTabs,
    withTabsGet: true,
    onFetch,
  });
  const st404 = await vm404.send({ type: "getState" });
  assert.equal(st404.jars.normal.staleSyncServerUrl, "");
  assert.equal(st404.jars.normal.staleSyncLabel, "");
  assert.equal(st404.lastError, "");
});

test("service-worker restore reconciles both jars before revoking stale labels so normal never deletes incognito's active session", async () => {
  const sharedLocalStore = {
    serverUrl: "https://panel-a.example.com",
    token: "token-a-secret",
    allowedHosts: "app.example.com",
    redactHeaders: false,
    syncSession: true,
  };
  const sharedTabs = [
    { id: 10, url: "https://app.example.com/normal", incognito: false },
    { id: 20, url: "https://app.example.com/incog", incognito: true },
  ];

  // Case 1: Normal is actively capturing (unsynced webRequest) carrying a stale ref for "old",
  // while Incognito is actively capturing (synced webRequest) owning label "old" on the SAME server.
  const activeCarriedStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "normal_unsynced",
        capturing: true,
        mode: "webRequest",
        tabId: 10,
        allowedHosts: ["app.example.com"],
        serverUrl: "https://panel-a.example.com",
        staleSyncServerUrl: "https://panel-a.example.com",
        staleSyncLabel: "old",
        syncSession: false,
        queued: 0,
        lastError: "",
      },
      incognito: {
        jar: "incognito",
        storeId: "1",
        label: "old",
        capturing: true,
        mode: "webRequest",
        tabId: 20,
        allowedHosts: ["app.example.com"],
        serverUrl: "https://panel-a.example.com",
        syncSession: true,
        queued: 0,
        lastError: "",
      },
    },
  };

  const vm1 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: activeCarriedStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const stNormal = await vm1.send({ type: "getState", jar: "normal" });
  const stIncog = await vm1.send({ type: "getState", jar: "incognito" });
  await new Promise((r) => setTimeout(r, 20));

  assert.equal(stNormal.capturing, true);
  assert.equal(stNormal.mode, "webRequest");
  assert.equal(stNormal.jars.normal.staleSyncServerUrl, "", "normal's superseded stale ref should be cleared");
  assert.equal(stNormal.jars.normal.staleSyncLabel, "");
  assert.equal(stNormal.lastError, "");
  assert.equal(stIncog.capturing, true);
  assert.equal(stIncog.mode, "webRequest");
  assert.equal(stIncog.label, "old");
  assert.equal(stIncog.syncSession, true);
  assert.equal(
    vm1.sessionDeletes.length,
    0,
    "restoring normal first must NEVER send DELETE for label 'old' owned by incognito"
  );
  assert.equal(activeCarriedStore.jars.normal.staleSyncServerUrl, "");
  assert.equal(activeCarriedStore.jars.normal.staleSyncLabel, "");

  // Case 2: Normal is idle carrying a stale ref for "old" (case-insensitive) while Incognito owns "OLD".
  const idleCarriedStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "account_a",
        capturing: false,
        mode: "idle",
        staleSyncServerUrl: "https://panel-a.example.com",
        staleSyncLabel: "old",
        queued: 0,
        lastError: 'Could not revoke live session "old" on https://panel-a.example.com after extension restart; reconnect that ARTEX server to revoke it.',
      },
      incognito: {
        jar: "incognito",
        storeId: "1",
        label: "OLD",
        capturing: true,
        mode: "webRequest",
        tabId: 20,
        allowedHosts: ["app.example.com"],
        serverUrl: "https://panel-a.example.com",
        syncSession: true,
        queued: 0,
        lastError: "",
      },
    },
  };
  const vm2 = createHarness({
    localStore: sharedLocalStore,
    sessionStore: idleCarriedStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });
  const st2Normal = await vm2.send({ type: "getState", jar: "normal" });
  const st2Incog = await vm2.send({ type: "getState", jar: "incognito" });
  assert.equal(vm2.sessionDeletes.length, 0, "idle normal stale ref must NEVER delete incognito's restored session");
  assert.equal(st2Normal.jars.normal.staleSyncServerUrl, "");
  assert.equal(st2Normal.jars.normal.staleSyncLabel, "");
  assert.equal(st2Normal.lastError, "");
  assert.equal(st2Incog.capturing, true);
  assert.equal(st2Incog.label, "OLD");
});

test("start blocks creating a second unresolved synced session while allowing unsynced captures or reconnecting the same slot", async () => {
  const sharedLocalStore = {
    serverUrl: "https://panel-b.example.com",
    token: "token-b-secret",
    allowedHosts: "app.example.com",
    redactHeaders: false,
    syncSession: true,
  };
  const sharedTabs = [{ id: 10, url: "https://app.example.com/home", incognito: false }];
  const sessionStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "old",
        capturing: false,
        mode: "idle",
        staleSyncServerUrl: "https://panel-a.example.com",
        staleSyncLabel: "old",
        queued: 0,
        lastError: "",
      },
      incognito: { jar: "incognito", capturing: false, mode: "idle", queued: 0, lastError: "" },
    },
  };

  let failDeleteOnA = false;
  const h = createHarness({
    localStore: sharedLocalStore,
    sessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
    onFetch: async (url, init, defaultFetch) => {
      if (failDeleteOnA && url.includes("/api/traffic/sessions/") && (init.method || "").toUpperCase() === "DELETE") {
        return { ok: false, status: 503, text: async () => "busy", json: async () => ({}) };
      }
      return defaultFetch(url, init);
    },
  });

  // 1. Starting a synced capture on (Server B, "new") while carrying unresolved (Server A, "old") is REFUSED.
  const refused = await h.send({ type: "start", label: "new", syncSession: true });
  assert.equal(refused.ok, false);
  assert.match(refused.error, /old/);
  assert.match(refused.error, /https:\/\/panel-a\.example\.com/);
  assert.equal(h.attachCalls.length, 0, "refused start must not attach debugger");
  assert.equal(h.sessionPosts.length, 0, "refused start must not post a second synced session");
  const stRefused = await h.send({ type: "getState" });
  assert.equal(stRefused.capturing, false);
  assert.equal(stRefused.jars.normal.staleSyncServerUrl, "https://panel-a.example.com");
  assert.equal(stRefused.jars.normal.staleSyncLabel, "old");

  // 2. Starting an unsynced capture (syncSession: false) on (Server B, "new") SUCCEEDS and carries the stale ref.
  const unsynced = await h.send({ type: "start", label: "new", syncSession: false });
  assert.equal(unsynced.ok, true);
  assert.equal(unsynced.syncSession, false);
  assert.equal(h.attachCalls.length, 1);
  assert.equal(h.sessionPosts.length, 0);
  const stUnsynced = await h.send({ type: "getState" });
  assert.equal(stUnsynced.capturing, true);
  assert.equal(stUnsynced.jars.normal.staleSyncServerUrl, "https://panel-a.example.com");
  assert.equal(stUnsynced.jars.normal.staleSyncLabel, "old");
  await h.send({ type: "stop" });

  // 3. Even on Server A, if DELETE returns 503 and the user tries to start a DIFFERENT synced label ("other"),
  // it is REFUSED to avoid creating a second unresolved session slot.
  sharedLocalStore.serverUrl = "https://panel-a.example.com";
  sharedLocalStore.token = "token-a-secret";
  failDeleteOnA = true;
  const refusedOtherOnA = await h.send({ type: "start", label: "other", syncSession: true });
  assert.equal(refusedOtherOnA.ok, false);
  assert.match(refusedOtherOnA.error, /old/);

  // 4. Reconnecting the EXACT SAME (Server A, "old") with syncSession: true SUCCEEDS and clears the stale ref
  // (even if the pre-start DELETE failed with 503, since this start re-establishes the same slot).
  const reconnected503 = await h.send({ type: "start", label: "OLD", syncSession: true });
  assert.equal(reconnected503.ok, true);
  const stReconnected = await h.send({ type: "getState" });
  assert.equal(stReconnected.capturing, true);
  assert.equal(stReconnected.jars.normal.staleSyncServerUrl, "");
  assert.equal(stReconnected.jars.normal.staleSyncLabel, "");
  assert.equal(stReconnected.lastError, "");
  assert.equal(h.sessionPosts.at(-1).url, "https://panel-a.example.com/api/traffic/sessions");
  assert.equal(h.sessionPosts.at(-1).body.label, "OLD");
  await h.send({ type: "stop" });
});

test("carried stale-session warning stays visible in getState after unsynced start and after successful flushNow", async () => {
  const sharedLocalStore = {
    serverUrl: "https://panel-b.example.com",
    token: "token-b-secret",
    allowedHosts: "app.example.com",
    redactHeaders: false,
    syncSession: false,
  };
  const sharedTabs = [{ id: 10, url: "https://app.example.com/home", incognito: false }];
  const sessionStore = {
    jars: {
      normal: {
        jar: "normal",
        storeId: "0",
        label: "old",
        capturing: false,
        mode: "idle",
        staleSyncServerUrl: "https://panel-a.example.com",
        staleSyncLabel: "old",
        queued: 0,
        lastError: "",
      },
      incognito: { jar: "incognito", capturing: false, mode: "idle", queued: 0, lastError: "" },
    },
  };

  const h = createHarness({
    localStore: sharedLocalStore,
    sessionStore,
    tabs: sharedTabs,
    withTabsGet: true,
  });

  // Start an unsynced capture while carrying the unresolved stale ref for (Server A, "old").
  const started = await h.send({ type: "start", label: "unsynced_b", syncSession: false });
  assert.equal(started.ok, true);

  // Immediately after start, getState().lastError MUST display the carried stale-session warning!
  const stAfterStart = await h.send({ type: "getState" });
  assert.equal(stAfterStart.capturing, true);
  assert.match(stAfterStart.lastError, /old/);
  assert.match(stAfterStart.lastError, /https:\/\/panel-a\.example\.com/);
  assert.equal(stAfterStart.jars.normal.lastError, stAfterStart.lastError);

  // Capture an exchange and complete a successful flushNow -> flushOnce resets owner.lastError = "",
  // yet the carried stale-session warning MUST STILL remain visible in both flushNow and getState!
  emitCdpSimple(h.cdpEvent, 10, "req-flush-1", "GET", "https://app.example.com/api/ping");
  await new Promise((r) => setTimeout(r, 20));
  const afterFlush = await h.send({ type: "flushNow" });
  assert.equal(afterFlush.ingested, 1);
  assert.equal(afterFlush.queued, 0);
  assert.match(afterFlush.lastError, /old/);
  assert.match(afterFlush.lastError, /https:\/\/panel-a\.example\.com/);

  const stAfterFlush = await h.send({ type: "getState" });
  assert.equal(stAfterFlush.lastError, afterFlush.lastError);
  assert.equal(stAfterFlush.jars.normal.lastError, afterFlush.lastError);

  // Switching back to Server A and calling disconnectSession revokes the stale ref -> warning vanishes!
  sharedLocalStore.serverUrl = "https://panel-a.example.com";
  sharedLocalStore.token = "token-a-secret";
  await h.send({ type: "disconnectSession" });
  assert.equal(h.sessionDeletes.length, 1);
  assert.equal(h.sessionDeletes[0].url, "https://panel-a.example.com/api/traffic/sessions/old");
  const stCleared = await h.send({ type: "getState" });
  assert.equal(stCleared.jars.normal.staleSyncServerUrl, "");
  assert.equal(stCleared.jars.normal.staleSyncLabel, "");
  assert.equal(stCleared.lastError, "");

  await h.send({ type: "stop" });
});

test("replacing start supersedes post-detach pending exchange without posting it and counts it in dropped", async () => {
  const h = createHarness({
    syncSession: false,
    tabs: [{ id: 10, url: "https://app.example.com/home", incognito: false }],
  });

  assert.equal((await h.send({ type: "start", label: "first_cap" })).ok, true);

  // Accept 1 exchange waiting for ExtraInfo (pending.size === 1, queue.length === 0, !flushInFlight).
  h.cdpEvent(10, "Network.requestWillBeSent", {
    requestId: "pending-detach-1",
    request: { method: "GET", url: "https://app.example.com/api/slow", headers: {} },
  });
  h.cdpEvent(10, "Network.responseReceived", {
    requestId: "pending-detach-1",
    hasExtraInfo: true,
    response: { status: 200, headers: { "content-type": "application/json" } },
  });
  h.cdpEvent(10, "Network.loadingFinished", { requestId: "pending-detach-1" });

  // Detach while the exchange is still waiting in waitForExtras, then immediately start a new capture.
  h.listeners.debuggerDetach({ tabId: 10 });
  const restarted = await h.send({ type: "start", label: "second_cap", syncSession: false });
  assert.equal(restarted.ok, true);

  const stImmediate = await h.send({ type: "getState" });
  assert.equal(stImmediate.dropped, 1, "superseded pending exchange must be counted in dropped immediately");

  // Wait past EXTRA_WAIT_MS (500ms) and stop: exchange is never posted and dropped stays exactly 1 (never double-counted).
  await new Promise((r) => setTimeout(r, 650));
  const stAfterWait = await h.send({ type: "getState" });
  assert.equal(stAfterWait.dropped, 1, "superseded pending exchange must be counted exactly once");
  await h.send({ type: "stop" });
  assert.deepEqual(h.postedExchanges, []);
});

