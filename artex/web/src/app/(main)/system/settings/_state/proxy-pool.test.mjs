import {
  canActivate,
  canDisableOrDelete,
  editPatch,
  failedApplySteps,
  holdsMask,
  isMasked,
  lastCheck,
  reapplyStillCurrent,
  typedOverMask,
} from "./proxy-pool.ts";
import assert from "node:assert/strict";
import test from "node:test";

const entry = (over = {}) => ({
  id: 1,
  label: "eu-1",
  address: "__masked__",
  address_set: true,
  enabled: true,
  active: false,
  egress_ip: null,
  last_check_at: null,
  last_check_ok: null,
  created_at: "2026-12-13T00:00:00Z",
  updated_at: "2026-12-13T00:00:00Z",
  ...over,
});

test("failedApplySteps lists only the failed steps, in run order", () => {
  assert.deepEqual(failedApplySteps(undefined), []);
  assert.deepEqual(failedApplySteps({ saved: true, recorder: "ok", browser_sync: "skipped", agents: "ok" }), []);
  assert.deepEqual(failedApplySteps({ saved: true, recorder: "failed", browser_sync: "ok", agents: "failed" }), [
    "recorder",
    "agents",
  ]);
});

test("activation needs an enabled entry with an address; the active one can be reapplied", () => {
  assert.equal(canActivate(entry()), true);
  assert.equal(canActivate(entry({ enabled: false })), false);
  assert.equal(canActivate(entry({ address_set: false })), false);
  assert.equal(canActivate(entry({ active: true })), true);
});

test("the active entry cannot be disabled or deleted", () => {
  assert.equal(canDisableOrDelete(entry()), true);
  assert.equal(canDisableOrDelete(entry({ active: true })), false);
});

test("lastCheck reads the stored result", () => {
  assert.equal(lastCheck(entry()), "never");
  assert.equal(lastCheck(entry({ last_check_at: "2026-12-13T01:00:00Z", last_check_ok: true })), "ok");
  assert.equal(lastCheck(entry({ last_check_at: "2026-12-13T01:00:00Z", last_check_ok: false })), "failed");
});

test("editPatch never sends a blank address, so the stored one is kept", () => {
  assert.equal(editPatch(entry(), { label: "eu-1", address: "" }), null);
  assert.equal(editPatch(entry(), { label: " eu-1 ", address: "   " }), null);
  assert.deepEqual(editPatch(entry(), { label: "eu-2", address: "" }), { label: "eu-2" });
  assert.deepEqual(editPatch(entry(), { label: "eu-1", address: " socks5://h:1080 " }), {
    address: "socks5://h:1080",
  });
});

test("isMasked matches the server's mask prefix, with or without a suffix", () => {
  assert.equal(isMasked("__masked__"), true);
  assert.equal(isMasked(" __masked__abc "), true);
  assert.equal(isMasked("socks5://h:1080"), false);
  assert.equal(isMasked(""), false);
});

test("editPatch never sends a masked address, even alongside a label edit", () => {
  assert.equal(editPatch(entry(), { label: "eu-1", address: "__masked__" }), null);
  assert.equal(editPatch(entry(), { label: "eu-1", address: "__masked__x" }), null);
  assert.deepEqual(editPatch(entry(), { label: "eu-2", address: "__masked__" }), { label: "eu-2" });
});

test("a reapply goes ahead only while the entry is still the active one", () => {
  assert.equal(reapplyStillCurrent(2, { global_proxy_pool_entry: { id: 2, label: "us-1" } }), true);
  // Another session switched to entry 3, or set the proxy by hand.
  assert.equal(reapplyStillCurrent(2, { global_proxy_pool_entry: { id: 3, label: "eu-1" } }), false);
  assert.equal(reapplyStillCurrent(2, { global_proxy_pool_entry: null }), false);
});

test("typedOverMask spots an address typed onto the masked placeholder", () => {
  assert.equal(typedOverMask("__masked__"), false);
  assert.equal(typedOverMask(" __masked__ "), false);
  assert.equal(typedOverMask("__masked__socks5://h:1080"), true);
  assert.equal(typedOverMask("socks5://h:1080"), false);
  // The token inside a real address (a password, say) is not the placeholder.
  assert.equal(typedOverMask("http://user:pass__masked__word@proxy.example"), false);
  assert.equal(holdsMask("__masked__socks5://h:1080"), true);
  assert.equal(holdsMask("http://user:pass__masked__word@proxy.example"), false);
  assert.equal(holdsMask("socks5://h:1080"), false);
  assert.equal(typedOverMask(""), false);
});
