import { getClientCookie } from "./cookie.client.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("getClientCookie preserves complete cookie values", () => {
  const originalDocument = Object.getOwnPropertyDescriptor(globalThis, "document");

  Object.defineProperty(globalThis, "document", {
    configurable: true,
    value: {
      cookie: "token=abc=123==; username=john; other=value",
    },
  });

  try {
    assert.equal(getClientCookie("username"), "john");
    assert.equal(getClientCookie("token"), "abc=123==");
    assert.equal(getClientCookie("missing"), undefined);
  } finally {
    if (originalDocument) {
      Object.defineProperty(globalThis, "document", originalDocument);
    } else {
      Reflect.deleteProperty(globalThis, "document");
    }
  }
});
