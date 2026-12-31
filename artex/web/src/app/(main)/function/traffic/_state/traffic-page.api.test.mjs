import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "0";
const { api } = await import("@/lib/api");

test("traffic list and HAR export preserve the same task filter alongside other filters", async (t) => {
  const requested = [];
  const stopped = new Error("stop before downloading a fixture");
  t.mock.method(globalThis, "fetch", async (url) => {
    const request = new URL(url, "https://fixture.invalid");
    requested.push(request);
    // This route is already covered by the backend. Inspect the query without
    // making a network request or initiating a browser download in this test.
    if (request.pathname.endsWith("/export/har")) throw stopped;
    return new Response(JSON.stringify({ enabled: true, count: 0, exchanges: [] }));
  });

  const taskId = "9223372036854775807";
  await api.traffic(2, 25, "history.example", "GET", "note", { taskId, status: "2xx", company: 3 });
  await assert.rejects(
    api.trafficExportHAR({ taskId, host: "history.example", method: "GET", q: "note", status: "2xx", company: 3 }),
    (err) => err === stopped,
  );
  assert.equal(requested[0].pathname, "/hunt/api/traffic");
  assert.equal(requested[1].pathname, "/hunt/api/traffic/export/har");
  for (const url of requested) {
    assert.equal(url.searchParams.get("task_id"), taskId);
    assert.equal(url.searchParams.get("host"), "history.example");
    assert.equal(url.searchParams.get("method"), "GET");
    assert.equal(url.searchParams.get("q"), "note");
    assert.equal(url.searchParams.get("status"), "2xx");
    assert.equal(url.searchParams.get("company"), "3");
  }
  assert.equal(requested[0].searchParams.get("page"), "2");
  assert.equal(requested[0].searchParams.get("size"), "25");

  await api.traffic(0, 25, "", "", "", { taskId: "" });
  await assert.rejects(api.trafficExportHAR({ taskId: "" }), (err) => err === stopped);
  assert.ok(requested.slice(2).every((url) => !url.searchParams.has("task_id")));
});

test("history and host reads forward the caller's cancellation signal", async (t) => {
  const controller = new AbortController();
  const requests = [];
  t.mock.method(globalThis, "fetch", (url, init) => {
    requests.push(new URL(url, "https://fixture.invalid").pathname);
    assert.equal(init.signal, controller.signal);
    return new Promise((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(init.signal.reason), { once: true });
    });
  });
  const traffic = api.traffic(0, 50, "", "", "", { taskId: "42", signal: controller.signal });
  const hosts = api.trafficHosts(controller.signal);
  controller.abort();
  await Promise.all([assert.rejects(traffic, { name: "AbortError" }), assert.rejects(hosts, { name: "AbortError" })]);
  assert.deepEqual(requests, ["/hunt/api/traffic", "/hunt/api/traffic/hosts"]);
});
