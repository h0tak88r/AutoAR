import {
  COVERAGE_PROFILES,
  canSubmitWaiver,
  formatFactScopeChips,
  frontierProgressPct,
  MAX_WAIVER_REASON_LEN,
  parseFactScope,
} from "./coverage-frontier.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("parseFactScope extracts valid observation_scope and scope_warning", () => {
  const payload = JSON.stringify({
    summary: "GET /admin returned 403 as anon",
    outcome: "negative",
    observation_scope: {
      host: "api.example.com",
      path: "/admin",
      method: "get",
      actor: "anon",
      status_code: 403,
      untested_dimensions: ["admin_role", "POST_method"],
    },
    scope_warning: "negative fact recorded without full actor matrix",
  });
  const parsed = parseFactScope(payload);
  assert.deepEqual(parsed.scope, {
    host: "api.example.com",
    path: "/admin",
    method: "GET",
    actor: "anon",
    status_code: 403,
    untested_dimensions: ["admin_role", "POST_method"],
  });
  assert.equal(parsed.warning, "negative fact recorded without full actor matrix");
  assert.deepEqual(formatFactScopeChips(parsed.scope), [
    "GET api.example.com/admin",
    "actor=anon",
    "HTTP 403",
    "untested: admin_role, POST_method",
  ]);
});

test("parseFactScope derives unscoped-negative warning from raw stored payloads", () => {
  // Stored node payloads carry outcome + observation_scope (no server-computed scope_warning).
  const unscoped = parseFactScope(JSON.stringify({ summary: "403 on /admin", outcome: "negative" }));
  assert.equal(unscoped.scope, null);
  assert.match(unscoped.warning ?? "", /actor and method not recorded/);

  const missingActor = parseFactScope(
    JSON.stringify({
      summary: "GET /admin returned 403",
      outcome: "negative",
      observation_scope: { host: "api.example.com", path: "/admin", method: "GET", status_code: 403 },
    }),
  );
  assert.match(missingActor.warning ?? "", /actor not recorded/);

  const missingMethod = parseFactScope(
    JSON.stringify({
      summary: "anon got 403 on /admin",
      outcome: "negative",
      observation_scope: { host: "api.example.com", path: "/admin", actor: "anon" },
    }),
  );
  assert.match(missingMethod.warning ?? "", /method not recorded/);

  const fullyScoped = parseFactScope(
    JSON.stringify({
      summary: "GET /admin returned 403 as anon",
      outcome: "negative",
      observation_scope: { host: "api.example.com", path: "/admin", method: "GET", actor: "anon", status_code: 403 },
    }),
  );
  assert.equal(fullyScoped.warning, null);

  const positive = parseFactScope(JSON.stringify({ summary: "open port 443", outcome: "positive" }));
  assert.equal(positive.warning, null);
});

test("parseFactScope ignores malformed, empty, or out-of-range payloads", () => {
  assert.deepEqual(parseFactScope(undefined), { scope: null, warning: null });
  assert.deepEqual(parseFactScope("not json"), { scope: null, warning: null });
  assert.deepEqual(parseFactScope(JSON.stringify({ observation_scope: { status_code: 999 } })), {
    scope: null,
    warning: null,
  });
  assert.deepEqual(parseFactScope(JSON.stringify({ scope_warning: "unscoped negative" })), {
    scope: null,
    warning: "unscoped negative",
  });
});

test("frontierProgressPct handles empty, partial, and complete frontiers", () => {
  assert.equal(frontierProgressPct({ open_count: 0, total_count: 0 }), null);
  assert.equal(frontierProgressPct({ open_count: 3, total_count: 10 }), 70);
  assert.equal(frontierProgressPct({ open_count: 0, total_count: 8 }), 100);
  assert.equal(frontierProgressPct({ open_count: 12, total_count: 10 }), 0);
});

test("canSubmitWaiver enforces non-empty trimmed reason up to 500 chars", () => {
  assert.equal(canSubmitWaiver(""), false);
  assert.equal(canSubmitWaiver("   "), false);
  assert.equal(canSubmitWaiver("out of test window"), true);
  assert.equal(canSubmitWaiver("a".repeat(MAX_WAIVER_REASON_LEN)), true);
  assert.equal(canSubmitWaiver("a".repeat(MAX_WAIVER_REASON_LEN + 1)), false);
});

test("COVERAGE_PROFILES matches backend built-in profiles", () => {
  assert.deepEqual(Object.keys(COVERAGE_PROFILES).sort(), ["auth_access", "recon_surface", "web_api"]);
  assert.ok(COVERAGE_PROFILES.web_api.riskClasses.includes("idor_bola"));
  assert.ok(COVERAGE_PROFILES.auth_access.riskClasses.includes("authn_bypass"));
  assert.ok(COVERAGE_PROFILES.recon_surface.riskClasses.includes("subdomain_asset"));
});
