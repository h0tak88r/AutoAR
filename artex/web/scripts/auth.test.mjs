import ts from "typescript";

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { sep } from "node:path";
import { test } from "node:test";
import vm from "node:vm";

// --- one 401 / 403 handler for every API call (src/lib/api-fetch.ts) ---

const transpile = (file) =>
  ts.transpileModule(readFileSync(new URL(file, import.meta.url), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
const TOKEN_KEY = "autoar_local_token";
const sources = {
  "@/lib/auth": transpile("../src/lib/auth.ts"),
  "@/lib/base-path": transpile("../src/lib/base-path.ts"),
  "@/lib/api-fetch": transpile("../src/lib/api-fetch.ts"),
  "@/lib/chunked-upload": transpile("../src/lib/chunked-upload.ts"),
  "@/lib/finding-poc": transpile("../src/lib/finding-poc.ts"),
  "@/lib/api": transpile("../src/lib/api.ts"),
};

// browser loads the API client against a fake browser with a stored session.
// respond(url, init) returns { status, body } for each request.
function browser(respond, env = {}) {
  const storage = new Map([[TOKEN_KEY, "synthetic-session"]]);
  // framed: AutoAR's page is the top window.
  const top = { location: { href: "/hunts/tasks" } };
  const window = { location: { href: "/hunt/tasks" }, top, dispatchEvent: (e) => events.push(e.type) };
  const events = [];
  const downloads = [];
  const revokedObjectURLs = [];
  const document = {
    body: {
      appendChild(link) {
        downloads.push(link);
      },
    },
    createElement(tag) {
      assert.equal(tag, "a");
      return {
        click() {
          this.clicked = true;
        },
        remove() {
          this.removed = true;
        },
      };
    },
  };
  const requests = [];
  const sseCalls = [];
  const loaded = {};
  const load = (name) => {
    if (!loaded[name]) {
      loaded[name] = {};
      vm.runInNewContext(sources[name], {
        exports: loaded[name],
        require,
        window,
        process: { env },
        document,
        Headers,
        FormData,
        URLSearchParams,
        AbortSignal,
        Event,
        URL: class extends URL {
          static createObjectURL() {
            return "blob:fixture";
          }
          static revokeObjectURL(url) {
            revokedObjectURLs.push(url);
          }
        },
        localStorage: {
          getItem: (k) => storage.get(k) ?? null,
          // AutoAR owns its token: nothing here may write or delete it.
          setItem: (k) => assert.fail(`unexpected write of ${k}`),
          removeItem: (k) => assert.fail(`unexpected removal of ${k}`),
        },
        fetch: async (url, init) => {
          requests.push({ url, init });
          const { status, body = "" } = respond(url, init);
          return {
            status,
            ok: status >= 200 && status < 300,
            json: async () => JSON.parse(body),
            text: async () => body,
            blob: async () => body,
            headers: { get: () => null },
          };
        },
      });
    }
    return loaded[name];
  };
  function require(name) {
    if (name in sources) return load(name);
    if (name === "@/i18n") return { t: (key, vars) => key.replace(/\{(\w+)\}/g, (_, k) => String(vars?.[k])) };
    if (name === "@/lib/mock/enabled") return { MOCK: false };
    if (name === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected mock request") };
    if (name === "@/lib/sse")
      return {
        SSEStream: class {
          constructor(...args) {
            sseCalls.push(args);
          }
        },
      };
    throw new Error(`Unexpected import: ${name}`);
  }
  return {
    ...load("@/lib/auth"),
    ...load("@/lib/api-fetch"),
    ...load("@/lib/api"),
    sseCalls,
    storage,
    window,
    document,
    requests,
    events,
    downloads,
    revokedObjectURLs,
  };
}

test("goToLogin moves the whole tab to AutoAR's login, also from inside a frame", () => {
  const b = browser(() => assert.fail("no request expected"));
  b.goToLogin();
  assert.equal(b.window.top.location.href, "/ui/");
  assert.equal(b.window.location.href, "/hunt/tasks");
  assert.equal(b.storage.get(TOKEN_KEY), "synthetic-session");
});

test("the token is AutoAR's", () => {
  const b = browser(() => assert.fail("no request expected"));
  assert.equal(b.getToken(), "synthetic-session");
  b.storage.clear();
  b.storage.set("artex_token", "old");
  assert.equal(b.getToken(), null);
});

test("HAR export keeps the active company and other traffic filters", async () => {
  for (const company of [42, null, undefined]) {
    const b = browser(() => ({ status: 200, body: "fixture HAR" }));
    await b.api.trafficExportHAR({
      company,
      host: "api.example.test",
      method: "GET",
      since: "2026-06-01T08:00:00Z",
      until: "2026-06-01T09:00:00Z",
    });
    const url = new URL(b.requests[0].url, "https://console.test");
    assert.equal(url.pathname, "/hunt/api/traffic/export/har");
    assert.equal(url.searchParams.get("company"), company == null ? null : String(company));
    assert.equal(url.searchParams.get("host"), "api.example.test");
    assert.equal(url.searchParams.get("method"), "GET");
    assert.equal(url.searchParams.get("since"), "2026-06-01T08:00:00Z");
    assert.equal(url.searchParams.get("until"), "2026-06-01T09:00:00Z");
    assert.equal(b.downloads[0].download, "artex-traffic.har");
    assert.equal(b.downloads[0].clicked, true);
    assert.equal(b.downloads[0].removed, true);
    assert.deepEqual(b.revokedObjectURLs, ["blob:fixture"]);
  }
});

test("the browser extension comes from AutoAR", async () => {
  const b = browser(() => ({ status: 200, body: "zip" }));
  await b.api.downloadBrowserLink();
  assert.equal(b.requests[0].url, "/api/browser-link/extension");
  assert.equal(new Headers(b.requests[0].init.headers).get("Authorization"), "Bearer synthetic-session");
  assert.equal(b.downloads[0].download, "autoar-browser-link.zip");
  assert.equal(b.downloads[0].clicked, true);
});

test("apiFetch sends the bearer token and keeps the caller's headers", async () => {
  const b = browser(() => ({ status: 200, body: "{}" }));
  const r = await b.apiFetch("/intercept/tool-config", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
  });
  assert.equal(r.status, 200);
  assert.equal(b.requests[0].url, "/hunt/api/intercept/tool-config");
  assert.equal(b.requests[0].init.method, "PUT");
  assert.equal(new Headers(b.requests[0].init.headers).get("Authorization"), "Bearer synthetic-session");
  assert.equal(new Headers(b.requests[0].init.headers).get("Content-Type"), "application/json");
  assert.equal(b.window.top.location.href, "/hunts/tasks");
});

test("apiFetch supports every HeadersInit format", async () => {
  const headerInputs = [
    new Headers([["X-Trace-Id", "from-headers"]]),
    [["X-Trace-Id", "from-tuples"]],
    { "X-Trace-Id": "from-object" },
  ];

  for (const headers of headerInputs) {
    const b = browser(() => ({ status: 200, body: "{}" }));
    await b.apiFetch("/tasks", { headers });
    const sent = new Headers(b.requests[0].init.headers);

    assert.equal(sent.get("X-Trace-Id"), new Headers(headers).get("X-Trace-Id"));
    assert.equal(sent.get("Authorization"), "Bearer synthetic-session");
  }
});

test("apiFetch keeps credentials same-origin and refuses redirects, even if the caller asks otherwise", async () => {
  const b = browser(() => ({ status: 200, body: "{}" }));
  await b.apiFetch("/tasks", { credentials: "include", redirect: "follow" });
  assert.equal(b.requests[0].init.credentials, "same-origin");
  assert.equal(b.requests[0].init.redirect, "error");
});

test("AutoAR's own API is called without the /hunt prefix, with the same token", async () => {
  const b = browser(() => ({ status: 200, body: '{"programs":[{"handle":"acme"}]}' }));
  const programs = await b.api.huntPrograms("a c&me");
  assert.equal(programs.length, 1);
  const url = new URL(b.requests[0].url, "https://console.test");
  assert.equal(url.pathname, "/api/hunt/engine/programs");
  assert.equal(url.searchParams.get("q"), "a c&me");
  assert.equal(new Headers(b.requests[0].init.headers).get("Authorization"), "Bearer synthetic-session");

  const c = browser(() => ({ status: 201, body: '{"id":3,"path":"/function/tasks/detail/?id=3"}' }));
  const created = await c.api.createTask({ goal: "g", turbo: true }, { platform: "h1", handle: "acme", targets: [] });
  assert.equal(created.path, "/function/tasks/detail/?id=3");
  assert.equal(c.requests[0].url, "/api/hunt/engine/tasks");
  assert.equal(c.requests[0].init.method, "POST");
  const sent = JSON.parse(c.requests[0].init.body);
  assert.deepEqual([sent.handle, sent.goal, sent.turbo], ["acme", "g", true]);
  assert.deepEqual(c.events, ["artex:target-gate-posture-refresh"]);

  // Without a program the form goes to ARTEX itself.
  const d = browser(() => ({ status: 201, body: '{"id":4}' }));
  await d.api.createTask({ goal: "g" });
  assert.equal(d.requests[0].url, "/hunt/api/tasks");
  assert.equal("handle" in JSON.parse(d.requests[0].init.body), false);
});

// http() and every API call that used to call fetch itself.
const callers = {
  "http()": (b) => b.http("/tasks"),
  workspaceUpload: (b) => b.api.workspaceUpload("dir", []),
  workspaceDownload: (b) => b.api.workspaceDownload("a.txt"),
  exportFindings: (b) => b.api.exportFindings({ format: "csv", scope: "all" }),
  downloadFindingPoC: (b) => b.api.downloadFindingPoC("1", "zip"),
  downloadFindingTrafficBody: (b) => b.api.downloadFindingTrafficBody("1", "2", "request"),
  trafficBlob: (b) => b.api.trafficBlob("abc"),
  trafficExportHAR: (b) => b.api.trafficExportHAR(),
  downloadBrowserLink: (b) => b.api.downloadBrowserLink(),
  report: (b) => b.api.report(),
  chatUpload: (b) => b.api.chatUpload("task", "1", []),
  uploadSkill: (b) => b.api.uploadSkill({ name: "s.zip" }),
  me: (b) => b.api.me(),
  interceptGetToolConfig: (b) => b.api.interceptGetToolConfig(),
  interceptSetToolConfig: (b) => b.api.interceptSetToolConfig([]),
  huntProgram: (b) => b.api.huntProgram("h1", "acme"),
  "createTask for a huntProgram": (b) => b.api.createTask({}, {}),
};

for (const [name, call] of Object.entries(callers)) {
  test(`${name}: a 401 goes to AutoAR's login`, async () => {
    const b = browser(() => ({ status: 401, body: '{"error":"token is invalid or expired"}' }));
    await assert.rejects(call(b), { name: "ApiError", status: 401, message: "Unauthorized" });
    assert.equal(b.requests.length, 1);
    assert.ok(
      b.requests[0].url.startsWith(/huntProgram|BrowserLink/.test(name) ? "/api/" : "/hunt/api/"),
      b.requests[0].url,
    );
    assert.equal(new Headers(b.requests[0].init.headers).get("Authorization"), "Bearer synthetic-session");
    assert.equal(b.storage.get(TOKEN_KEY), "synthetic-session");
    assert.equal(b.window.top.location.href, "/ui/");
  });

  test(`${name}: a 403 throws ForbiddenError and keeps the session`, async () => {
    const b = browser(() => ({ status: 403, body: '{"error":"Members cannot do this"}' }));
    const err = await call(b).then(
      () => assert.fail("expected a rejection"),
      (e) => e,
    );
    assert.ok(err instanceof b.ForbiddenError, String(err));
    assert.ok(err instanceof b.ApiError);
    assert.equal(err.status, 403);
    assert.equal(err.message, "Members cannot do this");
    assert.equal(b.storage.get(TOKEN_KEY), "synthetic-session");
    assert.equal(b.window.top.location.href, "/hunts/tasks");
  });
}

test("a 403 that explains nothing gets a clear message", async () => {
  for (const body of ["", '{"error":"Forbidden"}', "<html>403</html>"]) {
    const b = browser(() => ({ status: 403, body }));
    await assert.rejects(b.http("/settings?x=1", { method: "POST", body: "{}" }), (e) => {
      assert.ok(e instanceof b.ForbiddenError);
      assert.equal(e.message, "Only an admin can do this (POST /settings).");
      return true;
    });
  }
});

test("allowedOr replaces only a refusal", async () => {
  const refused = browser(() => ({ status: 403, body: "" }));
  assert.equal(await refused.allowedOr(refused.api.settings(), null), null);
  const broken = browser(() => ({ status: 500, body: '{"error":"down"}' }));
  await assert.rejects(broken.allowedOr(broken.api.settings(), null), { message: "down" });
});

test("other errors from http() are unchanged", async () => {
  const b = browser(() => ({ status: 409, body: '{"error":"already running"}' }));
  await assert.rejects(b.http("/tasks"), (e) => {
    assert.ok(e instanceof b.ApiError);
    assert.ok(!(e instanceof b.ForbiddenError));
    assert.equal(e.status, 409);
    assert.equal(e.message, "already running");
    return true;
  });
  assert.equal(b.window.top.location.href, "/hunts/tasks");
});

test("without a token the pages open only when AutoAR runs without a login", async () => {
  const open = browser(() => ({ status: 200, body: '{"username":"","role":"admin"}' }));
  open.storage.clear();
  assert.equal(await open.mayEnter(), true);
  assert.equal(open.requests[0].url, "/hunt/api/me");
  assert.equal(open.window.top.location.href, "/hunts/tasks");

  const signedOut = browser(() => ({ status: 401, body: '{"error":"missing token"}' }));
  signedOut.storage.clear();
  assert.equal(await signedOut.mayEnter(), false);

  const signedIn = browser(() => assert.fail("no request expected"));
  assert.equal(await signedIn.mayEnter(), true);
});

test("asking who is at work gives up, so a dead connection cannot stop the polling", async () => {
  const b = browser(() => ({ status: 200, body: '{"status":"running","agents":null}' }));
  assert.equal((await b.api.workingAgents("3")).agents.length, 0);
  assert.ok(b.requests[0].init.signal instanceof AbortSignal);
});

test("openSSE reads the stream below /hunt with the token getter and the login redirect", () => {
  const b = browser(() => assert.fail("no request expected"));
  b.openSSE("/api/events");
  assert.equal(b.sseCalls.length, 1);
  const [url, getToken, unauthorized] = b.sseCalls[0];
  assert.equal(url, "/hunt/api/events");
  assert.equal(getToken, b.getToken);
  assert.equal(unauthorized, b.goToLogin);

  const direct = browser(() => assert.fail("no request expected"), { NEXT_PUBLIC_SSE_BASE: "http://localhost:8787" });
  assert.equal(direct.sseUrl("/api/events"), "http://localhost:8787/api/events");
});

test("FormData uploads leave Content-Type to the browser", async () => {
  for (const call of [
    (b) => b.api.workspaceUpload("dir", []),
    (b) => b.api.chatUpload("task", "1", []),
    (b) => b.api.uploadSkill({ name: "s.zip" }),
  ]) {
    const b = browser(() => ({ status: 200, body: "{}" }));
    await call(b);
    assert.equal(b.requests.length, 1);
    assert.equal(new Headers(b.requests[0].init.headers).get("Content-Type"), null);
  }
});

// Only the shared helper and the SSE client touch the network directly.
test("no other source file calls the network directly", () => {
  const src = new URL("../src/", import.meta.url);
  const allowed = new Set(["lib/api-fetch.ts", "lib/sse.ts"]);
  const direct = (file, text) => {
    const kinds = {
      tsx: ts.ScriptKind.TSX,
      jsx: ts.ScriptKind.JSX,
      js: ts.ScriptKind.JS,
      mjs: ts.ScriptKind.JS,
      cjs: ts.ScriptKind.JS,
    };
    const kind = kinds[file.slice(file.lastIndexOf(".") + 1)] ?? ts.ScriptKind.TS;
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    let found = false;
    const visit = (node) => {
      if (found) return;
      if (ts.isCallExpression(node)) {
        const callee = node.expression;
        if (ts.isIdentifier(callee)) {
          if (callee.text === "fetch" || callee.text === "sendBeacon") found = true;
        } else if (ts.isPropertyAccessExpression(callee)) {
          const name = callee.name.text;
          const base = callee.expression;
          if (name === "fetch" && ts.isIdentifier(base) && ["window", "globalThis", "self"].includes(base.text))
            found = true;
          if (name === "sendBeacon") found = true;
        }
      } else if (ts.isNewExpression(node)) {
        const callee = node.expression;
        if (ts.isIdentifier(callee) && ["XMLHttpRequest", "EventSource"].includes(callee.text)) found = true;
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
    return found;
  };
  const offenders = [];
  for (const entry of readdirSync(src, { recursive: true })) {
    const file = String(entry).split(sep).join("/");
    if (!/\.(ts|tsx|js|mjs|cjs|jsx)$/.test(file) || allowed.has(file)) continue;
    if (/\.(test|spec)\.[cm]?[jt]sx?$/.test(file)) continue;
    if (direct(file, readFileSync(new URL(file, src), "utf8"))) offenders.push(file);
  }
  assert.deepEqual(offenders, []);
});

test("the side menu asks for the number of pending approvals, not for their contents", async () => {
  const { api, requests } = browser(() => ({ status: 200, body: '{"count":3}' }));
  assert.equal(await api.interceptPendingCount(), 3);
  assert.deepEqual(
    requests.map((r) => r.url),
    ["/hunt/api/intercept/pending/count"],
  );
});
