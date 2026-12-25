import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
const {
  collectSameOriginRoutes,
  isSameOrigin,
  resolveSameOriginRoute,
  shouldAttachCookies,
  stripCookieHeader,
} = require("./runtime_harvest.js");

const ORIGIN = "http://127.0.0.1:8080";
const PAGE_URL = "http://127.0.0.1:8080/app/home";

test("allows same-origin protocol-relative links and rejects cross-origin ones", () => {
  assert.equal(resolveSameOriginRoute("//127.0.0.1:8080/admin", PAGE_URL, ORIGIN), "http://127.0.0.1:8080/admin");
  assert.equal(resolveSameOriginRoute("//127.0.0.1:8080/inside", PAGE_URL, ORIGIN), "http://127.0.0.1:8080/inside");
  assert.equal(resolveSameOriginRoute("/relative", PAGE_URL, ORIGIN), "http://127.0.0.1:8080/relative");
  assert.equal(resolveSameOriginRoute("subpage", PAGE_URL, ORIGIN), "http://127.0.0.1:8080/app/subpage");

  assert.equal(resolveSameOriginRoute("//evil.test/admin", PAGE_URL, ORIGIN), null);
  assert.equal(resolveSameOriginRoute("//127.0.0.1:9999/admin", PAGE_URL, ORIGIN), null);
  assert.equal(resolveSameOriginRoute("https://127.0.0.1:8080/admin", PAGE_URL, ORIGIN), null);
  assert.equal(resolveSameOriginRoute("https://other.test/x", PAGE_URL, ORIGIN), null);
  assert.equal(resolveSameOriginRoute("http://[invalid", PAGE_URL, ORIGIN), null);
});

test("collectSameOriginRoutes keeps same-origin protocol-relative links and deduplicates by URL", () => {
  const routes = collectSameOriginRoutes(
    ["/"],
    [
      "//127.0.0.1:8080/admin",
      "/admin",
      "//127.0.0.1:8080/inside",
      "//evil.test/steal",
      "//127.0.0.1:9999/other-port",
      "/",
    ],
    PAGE_URL,
    ORIGIN,
  );
  assert.deepEqual(routes, [
    { route: "/", url: "http://127.0.0.1:8080/" },
    { route: "//127.0.0.1:8080/admin", url: "http://127.0.0.1:8080/admin" },
    { route: "//127.0.0.1:8080/inside", url: "http://127.0.0.1:8080/inside" },
  ]);
});

test("shouldAttachCookies preserves empty list and enforces exact origin", () => {
  const cookies = [{ name: "sid", value: "abc" }];
  assert.equal(shouldAttachCookies("http://127.0.0.1:8080/api/me", ORIGIN, cookies), true);
  assert.equal(shouldAttachCookies("http://127.0.0.1:8080/api/me", ORIGIN, []), false);
  assert.equal(shouldAttachCookies("http://127.0.0.1:8080/api/me", ORIGIN, null), false);
  assert.equal(shouldAttachCookies("http://127.0.0.1:9999/api/me", ORIGIN, cookies), false);
  assert.equal(shouldAttachCookies("https://other.test/api/me", ORIGIN, cookies), false);
  assert.equal(shouldAttachCookies("not-a-url", ORIGIN, cookies), false);
});

test("isSameOrigin and stripCookieHeader guard off-origin browser requests", () => {
  assert.equal(isSameOrigin("http://127.0.0.1:8080/assets/app.js", ORIGIN), true);
  assert.equal(isSameOrigin("http://127.0.0.1:9999/assets/app.js", ORIGIN), false);
  assert.equal(isSameOrigin("https://cdn.example.test/a.js", ORIGIN), false);
  assert.deepEqual(stripCookieHeader({ Accept: "*/*", Cookie: "sid=1", cookie: "a=b" }), { Accept: "*/*" });
});
