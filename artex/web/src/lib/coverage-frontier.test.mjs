import {
  COVERAGE_PROFILES,
  canSubmitWaiver,
  coveragePct,
  formatFactScopeChips,
  frontierCellKey,
  frontierProgressPct,
  frontierWaiveKey,
  isSameFrontierKey,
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

test("coverage percentages reach 100 only when nothing is left", () => {
  assert.equal(frontierProgressPct({ open_count: 1, total_count: 200 }), 99);
  assert.equal(coveragePct(399, 400), 99);
  assert.equal(coveragePct(400, 400), 100);
  assert.equal(coveragePct(0, 0), null);
});

test("canSubmitWaiver enforces non-empty trimmed reason up to 500 chars", () => {
  assert.equal(canSubmitWaiver(""), false);
  assert.equal(canSubmitWaiver("   "), false);
  assert.equal(canSubmitWaiver("out of test window"), true);
  assert.equal(canSubmitWaiver("a".repeat(MAX_WAIVER_REASON_LEN)), true);
  assert.equal(canSubmitWaiver("a".repeat(MAX_WAIVER_REASON_LEN + 1)), false);
});

test("COVERAGE_PROFILES matches backend built-in profiles", () => {
  assert.deepEqual(Object.keys(COVERAGE_PROFILES).sort(), ["android_apk", "auth_access", "recon_surface", "web_api"]);
  assert.ok(COVERAGE_PROFILES.web_api.riskClasses.includes("idor_bola"));
  assert.ok(COVERAGE_PROFILES.auth_access.riskClasses.includes("authn_bypass"));
  assert.ok(COVERAGE_PROFILES.recon_surface.riskClasses.includes("subdomain_asset"));
  assert.deepEqual(COVERAGE_PROFILES.android_apk.riskClasses, [
    "exported_component",
    "deeplink",
    "provider_access",
    "insecure_config",
    "hardcoded_secret",
    "insecure_logging",
    "insecure_storage",
    "weak_crypto",
    "webview",
    "native_code",
    "route_discovery",
    "authn_authz",
    "idor_bola",
    "injection",
    "ssrf",
    "business_logic",
    "misconfig",
  ]);
});

test("frontierCellKey, isSameFrontierKey, and frontierWaiveKey distinguish vectors on the same surface", () => {
  const deeplink = {
    surface: "com.example/.MainActivity",
    risk_area: "authn_bypass",
    actor: "app:com.attacker",
    vector: "deeplink",
  };
  const exported = {
    surface: "com.example/.MainActivity",
    risk_area: "authn_bypass",
    actor: "app:com.attacker",
    vector: "exported_activity",
  };
  const legacyEmpty = {
    surface: "com.example/.MainActivity",
    risk_area: "authn_bypass",
    actor: "app:com.attacker",
  };
  assert.notEqual(frontierCellKey(deeplink), frontierCellKey(exported));
  assert.notEqual(frontierCellKey(deeplink), frontierCellKey(legacyEmpty));
  assert.equal(frontierCellKey(deeplink), "com.example/.MainActivity|authn_bypass|app:com.attacker|deeplink");
  assert.equal(frontierCellKey(legacyEmpty), "com.example/.MainActivity|authn_bypass|app:com.attacker|");

  assert.equal(isSameFrontierKey(deeplink, { ...deeplink }), true);
  assert.equal(isSameFrontierKey(deeplink, exported), false);
  assert.equal(isSameFrontierKey(legacyEmpty, { ...legacyEmpty, vector: "" }), true);
  assert.equal(isSameFrontierKey(null, deeplink), false);

  assert.deepEqual(frontierWaiveKey(deeplink), {
    surface: "com.example/.MainActivity",
    risk_area: "authn_bypass",
    vector: "deeplink",
    actor: "app:com.attacker",
  });
});
