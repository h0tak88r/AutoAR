import assert from "node:assert/strict";
import test from "node:test";

const { api } = await import("@/lib/api");

test("linking a browser talks to AutoAR about this hunt, and a deleted link answers with nothing", async () => {
  const calls = [];
  const answers = {
    GET: { links: [{ id: 3, name: "attacker" }] },
    POST: { code: "K7QD-M2XR", expires_at: "2030-01-01T00:10:00Z" },
  };
  globalThis.fetch = async (url, init) => {
    const method = init?.method ?? "GET";
    calls.push([method, url, init?.body]);
    return method === "DELETE" ? new Response(null, { status: 204 }) : new Response(JSON.stringify(answers[method]));
  };
  assert.deepEqual(await api.browserLinks({ task: "12" }), [{ id: 3, name: "attacker", sites: [] }]);
  assert.equal((await api.newBrowserLinkCode({ task: "12" })).code, "K7QD-M2XR");
  assert.equal(await api.deleteBrowserLink(3), undefined);
  // Before the hunt there is only its program.
  const planned = { platform: "h1", handle: "acme" };
  await api.browserLinks(planned);
  await api.newBrowserLinkCode(planned);
  assert.deepEqual(calls, [
    ["GET", "/api/hunt/engine/browser-links?task=12", undefined],
    ["POST", "/api/hunt/engine/browser-links", '{"task":12}'],
    ["DELETE", "/api/hunt/engine/browser-links/3", undefined],
    ["GET", "/api/hunt/engine/browser-links?platform=h1&handle=acme", undefined],
    ["POST", "/api/hunt/engine/browser-links", '{"platform":"h1","handle":"acme"}'],
  ]);
});
