import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const transpile = (file) =>
  ts.transpileModule(fs.readFileSync(path.join(web, file), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
const output = transpile("src/lib/api.ts");
// api.ts sends its requests through these two modules; they run for real.
const helpers = {
  "@/lib/api-fetch": transpile("src/lib/api-fetch.ts"),
  "@/lib/auth": transpile("src/lib/auth.ts"),
  "@/lib/base-path": transpile("src/lib/base-path.ts"),
  "@/lib/chunked-upload": transpile("src/lib/chunked-upload.ts"),
  "@/lib/finding-poc": transpile("src/lib/finding-poc.ts"),
};
const MiB = 1024 * 1024;

function setup(mock = false, respond = () => ({ ok: true, json: async () => ({ attachments: [] }) })) {
  const requests = [];
  const forms = [];
  const exports = {};
  const loaded = {};
  const sandbox = (moduleExports) => ({
    exports: moduleExports,
    require(name) {
      if (name === "@/lib/mock/enabled") return { MOCK: mock };
      if (name === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected mock request") };
      if (name === "@/lib/sse") return { SSEStream: class {} };
      // English passthrough: assertions below match the source (English) messages.
      if (name === "@/i18n")
        return { t: (key, vars) => key.replace(/\{(\w+)\}/g, (m, k) => (vars && k in vars ? String(vars[k]) : m)) };
      if (name in helpers) {
        if (!loaded[name]) {
          loaded[name] = {};
          vm.runInNewContext(helpers[name], sandbox(loaded[name]));
        }
        return loaded[name];
      }
      throw new Error("Unexpected import: " + name);
    },
    Headers,
    FormData: class {
      fields = [];
      constructor() {
        forms.push(this);
      }
      append(name, value) {
        this.fields.push([name, value]);
      }
    },
    fetch: async (url, init) => {
      requests.push({ url, init });
      return respond(url, init);
    },
    Blob,
    AbortController,
    setTimeout,
    clearTimeout,
  });
  vm.runInNewContext(output, sandbox(exports));
  return { api: exports.api, chunked: loaded["@/lib/chunked-upload"], requests, forms };
}

for (const scope of ["task", "session", "staging"]) {
  test(scope + ": rejects oversized single and combined files before FormData or fetch", async () => {
    const s = setup();
    for (const sizes of [[512 * MiB + 1], [256 * MiB, 256 * MiB + 1]]) {
      const files = sizes.map((size, i) => ({ name: i + ".apk", size }));
      await assert.rejects(s.api.chatUpload(scope, "42", files), /512 MiB.*combined size/);
    }
    assert.equal(s.forms.length, 0);
    assert.equal(s.requests.length, 0);
  });

  test(scope + ": accepts ordinary files and exactly 512 MiB, including combined files", async () => {
    for (const sizes of [[129 * MiB], [512 * MiB], [256 * MiB, 256 * MiB]]) {
      const s = setup();
      const files = sizes.map((size, i) => ({ name: i + ".apk", size }));
      const result = await s.api.chatUpload(scope, "42", files);
      assert.equal(result.attachments.length, 0);
      assert.equal(s.requests.length, 1);
      assert.equal(s.requests[0].url, "/hunt/api/chat/upload?scope=" + scope + "&id=42");
      assert.equal(s.requests[0].init.method, "POST");
      assert.equal(s.requests[0].init.body, s.forms[0]);
      assert.deepEqual(
        s.forms[0].fields,
        files.map((file) => ["file", file]),
      );
    }
  });
}

test("mock uploads enforce the same combined limit", async () => {
  const s = setup(true);
  await assert.rejects(s.api.chatUpload("staging", "42", [{ name: "app.apk", size: 512 * MiB + 1 }]), /512 MiB/);
  const result = await s.api.chatUpload("staging", "42", [{ name: "app.apk", size: 512 * MiB }]);
  assert.equal(result.attachments[0].size, 512 * MiB);
  assert.equal(s.requests.length, 0);
});

// A download response whose body is served chunk by chunk and records how much was read.
function download(chunks, headers = {}) {
  const body = { pulled: 0, cancelled: false };
  const queue = chunks.map((n) => new Uint8Array(n).fill(7));
  body.stream = new ReadableStream(
    {
      pull(controller) {
        const next = queue.shift();
        if (!next) return controller.close();
        body.pulled += next.byteLength;
        controller.enqueue(next);
      },
      cancel() {
        body.cancelled = true;
      },
    },
    { highWaterMark: 0 },
  ); // pull only when the reader asks, so `pulled` counts what api.ts read
  const response = { ok: true, status: 200, headers: new Headers(headers), body: body.stream };
  return { body, response };
}

test("workspace list and file reads forward cancellation and preserve encoded paths", async () => {
  const s = setup();
  const controller = new AbortController();
  await s.api.workspaceList("my folder", controller.signal);
  await s.api.workspaceRead("my folder/#1.txt", controller.signal);
  assert.equal(s.requests[0].url, "/hunt/api/workspace/list?path=my%20folder");
  assert.equal(s.requests[1].url, "/hunt/api/workspace/read?path=my%20folder%2F%231.txt");
  for (const request of s.requests) assert.equal(request.init.signal, controller.signal);
});

test("workspaceImage loads the file through the download route and types the Blob itself", async () => {
  const { response } = download([2, 1], { "Content-Length": "3", "Content-Type": "text/html" });
  const s = setup(false, () => response);
  const blob = await s.api.workspaceImage("tasks/3/shot.png", "image/png", 3);
  assert.equal(s.requests[0].url, "/hunt/api/workspace/download?path=tasks%2F3%2Fshot.png");
  assert.equal(blob.type, "image/png");
  assert.equal(blob.size, 3);
});

test("workspaceImage refuses a declared length over the limit without reading the body", async () => {
  const { body, response } = download([4], { "Content-Length": String(11 * MiB) });
  const s = setup(false, () => response);
  assert.equal(await s.api.workspaceImage("big.png", "image/png", 10 * MiB), null);
  assert.equal(body.pulled, 0);
  assert.equal(body.cancelled, true);
});

test("workspaceImage stops reading a body without a length once it passes the limit", async () => {
  const { body, response } = download([2, 2, 2, 2]);
  const s = setup(false, () => response);
  assert.equal(await s.api.workspaceImage("grown.png", "image/png", 3), null);
  assert.equal(body.cancelled, true);
  assert.equal(body.pulled, 4);
});

test("workspaceImage passes on the server's error", async () => {
  const s = setup(false, () => ({ ok: false, status: 400, json: async () => ({ error: "invalid path" }) }));
  await assert.rejects(s.api.workspaceImage("../x.png", "image/png", 10 * MiB), /invalid path/);
});

test("workspaceTail asks for the last bytes with a suffix range", async () => {
  const { response } = download([2, 2], { "Content-Length": "4", "Content-Range": "bytes 96-99/100" });
  const s = setup(false, () => ({ ...response, status: 206 }));
  const bytes = await s.api.workspaceTail("tasks/3/big.log", 4);
  assert.equal(s.requests[0].url, "/hunt/api/workspace/download?path=tasks%2F3%2Fbig.log");
  assert.equal(new Headers(s.requests[0].init.headers).get("Range"), "bytes=-4");
  assert.deepEqual([...bytes], [7, 7, 7, 7]);
});

test("workspaceTail gives up when the server ignores the range and sends the whole file", async () => {
  const { body, response } = download([4, 4, 4], { "Content-Length": "12" });
  const s = setup(false, () => response);
  assert.equal(await s.api.workspaceTail("tasks/3/big.log", 4), null);
  assert.equal(body.cancelled, true);
});

function makeMockFile(name, bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const blob = new Blob([buf]);
  return {
    name,
    size: buf.byteLength,
    slice(start, end) {
      return blob.slice(start, end);
    },
  };
}

for (const status of [401, 403]) {
  test(`chunked upload: HTTP ${status} stops retries and cleans up the session`, async () => {
    const s = setup(false, (url, init) => {
      if (url === "/hunt/api/uploads/init") {
        return { ok: true, json: async () => ({ uploadId: "u1", chunkSize: 4, totalChunks: 1 }) };
      }
      if (init.method === "DELETE") return { ok: true };
      return { ok: false, status, json: async () => ({ error: "denied" }) };
    });
    await assert.rejects(
      s.api.chatUpload("task", "7", [makeMockFile("sample.txt", 4)], { threshold: 1, baseDelayMs: 0 }),
      { status, message: status === 401 ? "Unauthorized" : "denied" },
    );
    assert.deepEqual(
      s.requests.map(({ init, url }) => [init.method, url]),
      [
        ["POST", "/hunt/api/uploads/init"],
        ["PUT", "/hunt/api/uploads/u1/chunks/0"],
        ["DELETE", "/hunt/api/uploads/u1"],
      ],
    );
  });
}

test("chunked upload: bounded concurrency across multiple files, out-of-order/retry, and progress", async () => {
  const sessions = new Map();
  let nextId = 1;
  let activeChunkUploads = 0;
  let peakChunkUploads = 0;
  let failedOnce = false;
  const progressEvents = [];

  const s = setup(false, async (url, init) => {
    if (url === "/hunt/api/uploads/init") {
      const body = JSON.parse(init.body);
      const uploadId = `u${nextId++}`;
      const totalChunks = Math.ceil(body.totalSize / body.chunkSize);
      sessions.set(uploadId, { body, chunks: new Map(), completed: false });
      return {
        ok: true,
        status: 200,
        json: async () => ({ uploadId, chunkSize: body.chunkSize, totalChunks, maxConcurrency: 8 }),
      };
    }
    const chunkMatch = url.match(/^\/hunt\/api\/uploads\/([^/]+)\/chunks\/(\d+)$/);
    if (chunkMatch) {
      const [, uploadId, idxStr] = chunkMatch;
      const idx = Number(idxStr);
      activeChunkUploads++;
      peakChunkUploads = Math.max(peakChunkUploads, activeChunkUploads);
      await new Promise((r) => setTimeout(r, 10));
      activeChunkUploads--;
      if (!failedOnce && idx === 1) {
        failedOnce = true;
        return { ok: false, status: 503, json: async () => ({ error: "transient" }) };
      }
      const data = new Uint8Array(await init.body.arrayBuffer());
      sessions.get(uploadId).chunks.set(idx, data);
      return { ok: true, status: 200, json: async () => ({ index: idx, size: data.byteLength }) };
    }
    const completeMatch = url.match(/^\/hunt\/api\/uploads\/([^/]+)\/complete$/);
    if (completeMatch) {
      const sess = sessions.get(completeMatch[1]);
      sess.completed = true;
      const totalChunks = Math.ceil(sess.body.totalSize / sess.body.chunkSize);
      for (let i = 0; i < totalChunks; i++) {
        assert.ok(sess.chunks.has(i), `missing chunk ${i}`);
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          attachment: {
            name: sess.body.filename,
            path: `uploads/${sess.body.filename}`,
            size: sess.body.totalSize,
            abs: `/work/uploads/${sess.body.filename}`,
          },
        }),
      };
    }
    throw new Error(`unexpected URL: ${url}`);
  });

  const fileA = makeMockFile("app1.apk", new Uint8Array(1000).fill(1));
  const fileB = makeMockFile("app2.apk", new Uint8Array(1000).fill(2));
  const res = await s.api.chatUpload("task", "7", [fileA, fileB], {
    threshold: 500,
    chunkSize: 250,
    concurrency: 3,
    baseDelayMs: 5,
    maxDelayMs: 10,
    onProgress: (p) => progressEvents.push(p),
  });

  assert.equal(res.attachments.length, 2);
  assert.equal(res.attachments[0].name, "app1.apk");
  assert.equal(res.attachments[1].name, "app2.apk");
  assert.ok(peakChunkUploads <= 3, `peak concurrency ${peakChunkUploads} exceeded bound 3`);
  assert.ok(peakChunkUploads >= 2, `expected parallel chunk uploads, got peak ${peakChunkUploads}`);
  assert.equal(failedOnce, true);
  assert.equal(progressEvents.at(-1).percent, 100);
});

test("chunked upload: cancel cleans up active session and pause/resume gates chunks", async () => {
  const deleted = [];
  const s = setup(false, async (url, init) => {
    if (url === "/hunt/api/uploads/init") {
      return {
        ok: true,
        status: 200,
        json: async () => ({ uploadId: "u-cancel", chunkSize: 100, totalChunks: 4 }),
      };
    }
    if (url.includes("/chunks/")) {
      return await new Promise((resolve, reject) => {
        const t = setTimeout(() => resolve({ ok: true, status: 200, json: async () => ({}) }), 50);
        init.signal?.addEventListener("abort", () => {
          clearTimeout(t);
          reject(new Error("aborted"));
        });
      });
    }
    if (init.method === "DELETE") {
      deleted.push(url);
      return { ok: true, status: 200, json: async () => ({ cancelled: true }) };
    }
    throw new Error(`unexpected URL: ${url}`);
  });

  const controller = new s.chunked.UploadController();
  const file = makeMockFile("big.apk", new Uint8Array(400));
  const uploadPromise = s.api.workspaceUpload("apks", [file], {
    threshold: 100,
    chunkSize: 100,
    concurrency: 2,
    controller,
  });

  setTimeout(() => controller.cancel(), 15);
  await assert.rejects(uploadPromise, /cancelled/i);
  assert.deepEqual(deleted, ["/hunt/api/uploads/u-cancel"]);
  assert.equal(s.chunked.clampUploadConcurrency(0), 1);
  assert.equal(s.chunked.clampUploadConcurrency(99), 8);
});

test("chunked upload: finalize and abort respect bounded concurrency and progress activeRequests", async () => {
  let nextId = 1;
  let activeAll = 0;
  let peakComplete = 0;
  let peakDelete = 0;
  let peakActiveReported = 0;

  const s = setup(false, async (url, init) => {
    activeAll++;
    try {
      if (url === "/hunt/api/uploads/init") {
        const body = JSON.parse(init.body);
        const uploadId = `u${nextId++}`;
        const totalChunks = body.totalSize === 0 ? 0 : Math.ceil(body.totalSize / body.chunkSize);
        return {
          ok: true,
          status: 200,
          json: async () => ({ uploadId, chunkSize: body.chunkSize, totalChunks, maxConcurrency: 8 }),
        };
      }
      if (url.includes("/complete")) {
        peakComplete = Math.max(peakComplete, activeAll);
        await new Promise((r) => setTimeout(r, 10));
        return {
          ok: true,
          status: 200,
          json: async () => ({
            attachment: { name: "empty.bin", path: "uploads/empty.bin", size: 0, abs: "/w/empty.bin" },
          }),
        };
      }
      if (url.includes("/chunks/")) {
        await new Promise((r) => setTimeout(r, 10));
        return { ok: false, status: 400, json: async () => ({ error: "bad chunk" }) };
      }
      if (init.method === "DELETE") {
        peakDelete = Math.max(peakDelete, activeAll);
        await new Promise((r) => setTimeout(r, 10));
        return { ok: true, status: 200, json: async () => ({ cancelled: true }) };
      }
      throw new Error(`unexpected URL: ${url}`);
    } finally {
      activeAll--;
    }
  });

  // 8 zero-byte files with concurrency=2 must never exceed 2 concurrent /complete calls.
  const emptyFiles = Array.from({ length: 8 }, (_, i) => makeMockFile(`empty-${i}.bin`, new Uint8Array(0)));
  const res = await s.api.chatUpload("staging", "d1", emptyFiles, {
    threshold: 0,
    concurrency: 2,
    onProgress: (p) => {
      peakActiveReported = Math.max(peakActiveReported, p.activeRequests);
    },
  });
  assert.equal(res.attachments.length, 8);
  assert.ok(peakComplete <= 2, `peak /complete concurrency ${peakComplete} exceeded bound 2`);
  assert.ok(peakActiveReported <= 2, `reported activeRequests ${peakActiveReported} exceeded bound 2`);

  // 7 failing files with concurrency=2 must never exceed 2 concurrent DELETE cleanup calls.
  peakActiveReported = 0;
  const nonEmptyFiles = Array.from({ length: 7 }, (_, i) => makeMockFile(`fail-${i}.bin`, new Uint8Array(100)));
  await assert.rejects(
    s.api.chatUpload("staging", "d2", nonEmptyFiles, {
      threshold: 0,
      chunkSize: 100,
      concurrency: 2,
      onProgress: (p) => {
        peakActiveReported = Math.max(peakActiveReported, p.activeRequests);
      },
    }),
    /bad chunk/,
  );
  assert.ok(peakDelete <= 2, `peak DELETE concurrency ${peakDelete} exceeded bound 2`);
  assert.ok(peakActiveReported <= 2, `reported activeRequests ${peakActiveReported} exceeded bound 2`);
});
