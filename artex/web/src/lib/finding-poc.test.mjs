import {
  buildVerifyReplayRequest,
  clampPoCTimeoutSeconds,
  defaultPoCFilename,
  findingPoCBundlePath,
  findingVerifyReplayPath,
  formatPoCStepTarget,
  isValidPoCParamName,
  POC_DEFAULT_TIMEOUT_SECONDS,
  parsePoCTimeoutInput,
  pocCompletenessVariant,
  pocDownloadFilename,
  summarizePoCBundle,
  verifyVerdictVariant,
} from "@/lib/finding-poc";
import { mockHandle } from "@/lib/mock/handler";

import assert from "node:assert/strict";
import test from "node:test";

function step(overrides = {}) {
  return {
    index: 0,
    binding_id: 101,
    role: "proof",
    method: "GET",
    scheme: "https",
    host: "api.example.com",
    path: "/v1/orders?id=1002",
    raw_target: "https://api.example.com/v1/orders?id=1002",
    mutating: false,
    expected: { status_code: 200 },
    ...overrides,
  };
}

test("parameter name validation enforces ^ARTEX_POC_[A-Z0-9_]+$", () => {
  assert.equal(isValidPoCParamName("ARTEX_POC_AUTH_HEADER"), true);
  assert.equal(isValidPoCParamName("ARTEX_POC_TOKEN_1"), true);
  assert.equal(isValidPoCParamName("ARTEX_POC_"), false);
  assert.equal(isValidPoCParamName("ARTEX_POC_lower"), false);
  assert.equal(isValidPoCParamName("AUTH_HEADER"), false);
  assert.equal(isValidPoCParamName("ARTEX_POC_A-B"), false);
});

test("bundle and verify-replay URL builders encode IDs and optional context_task", () => {
  assert.equal(findingPoCBundlePath(42), "/exploration/findings/42/poc-bundle?format=json");
  assert.equal(
    findingPoCBundlePath("f/1", "python", "task 9"),
    "/exploration/findings/f%2F1/poc-bundle?format=python&context_task=task+9",
  );
  assert.equal(findingVerifyReplayPath(42), "/exploration/findings/42/verify-replay");
  assert.equal(findingVerifyReplayPath("f-2", "t-1"), "/exploration/findings/f-2/verify-replay?context_task=t-1");
});

test("safe download filename builder sanitizes IDs and Content-Disposition headers", () => {
  assert.equal(defaultPoCFilename(42, "python"), "finding-42-repro.py");
  assert.equal(defaultPoCFilename(42, "shell"), "finding-42-repro.sh");
  assert.equal(defaultPoCFilename(42, "zip"), "finding-42-poc.zip");
  assert.equal(defaultPoCFilename("../evil", "zip"), "finding-evil-poc.zip");
  assert.equal(defaultPoCFilename("...", "zip"), "finding-finding-poc.zip");

  assert.equal(pocDownloadFilename(42, "python", 'attachment; filename="finding-42-repro.py"'), "finding-42-repro.py");
  assert.equal(pocDownloadFilename(42, "shell", "attachment; filename=custom-poc.sh"), "custom-poc.sh");
  // Path traversal or control characters in header are ignored in favor of default filename.
  assert.equal(pocDownloadFilename(42, "zip", 'attachment; filename="../../etc/passwd"'), "passwd");
  assert.equal(pocDownloadFilename(42, "zip", 'attachment; filename="../.."'), "finding-42-poc.zip");
  assert.equal(pocDownloadFilename(42, "zip", 'attachment; filename="bad name;evil.zip"'), "finding-42-poc.zip");
});

test("summarizePoCBundle detects replayability, mutating steps, and parameters", () => {
  const narrative = summarizePoCBundle({
    completeness: "narrative_only",
    steps: [],
    parameters: [],
  });
  assert.equal(narrative.canVerifyReplay, false);
  assert.equal(narrative.hasMutating, false);
  assert.equal(narrative.stepCount, 0);

  const nonReplayableOnly = summarizePoCBundle({
    completeness: "partial",
    steps: [step({ non_replayable: true, mutating: true })],
    parameters: [],
  });
  assert.equal(nonReplayableOnly.canVerifyReplay, false);
  assert.equal(nonReplayableOnly.replayableStepCount, 0);
  assert.equal(nonReplayableOnly.nonReplayableStepCount, 1);
  assert.equal(nonReplayableOnly.hasMutating, true);

  const executable = summarizePoCBundle({
    completeness: "executable",
    steps: [
      step({ index: 0, method: "GET", mutating: false }),
      step({ index: 1, method: "POST", mutating: true, weak_assertion: true }),
    ],
    parameters: [
      { name: "ARTEX_POC_AUTH_HEADER", kind: "header", required: true, description: "Auth" },
      { name: "ARTEX_POC_CSRF_TOKEN", kind: "header", required: false, description: "CSRF" },
    ],
  });
  assert.equal(executable.canVerifyReplay, true);
  assert.equal(executable.stepCount, 2);
  assert.equal(executable.replayableStepCount, 2);
  assert.equal(executable.mutatingStepCount, 1);
  assert.equal(executable.hasMutating, true);
  assert.equal(executable.hasWeakAssertions, true);
  assert.equal(executable.requiredParams.length, 1);
  assert.equal(executable.optionalParams.length, 1);
});

test("timeout clamping and input parsing respect 1..60 bounds", () => {
  assert.equal(clampPoCTimeoutSeconds(undefined), POC_DEFAULT_TIMEOUT_SECONDS);
  assert.equal(clampPoCTimeoutSeconds(0), 1);
  assert.equal(clampPoCTimeoutSeconds(999), 60);
  assert.equal(clampPoCTimeoutSeconds("25"), 25);

  assert.equal(parsePoCTimeoutInput(""), POC_DEFAULT_TIMEOUT_SECONDS);
  assert.equal(parsePoCTimeoutInput("1"), 1);
  assert.equal(parsePoCTimeoutInput("60"), 60);
  assert.equal(parsePoCTimeoutInput("0"), null);
  assert.equal(parsePoCTimeoutInput("61"), null);
  assert.equal(parsePoCTimeoutInput("15.5"), null);
  assert.equal(parsePoCTimeoutInput("abc"), null);
});

test("buildVerifyReplayRequest validates required and named parameters", () => {
  const parameters = [
    { name: "ARTEX_POC_AUTH_HEADER", kind: "header", required: true, description: "Auth" },
    { name: "ARTEX_POC_OPT", kind: "cookie", required: false, description: "Opt" },
  ];

  const missing = buildVerifyReplayRequest({
    allowMutating: false,
    timeoutSeconds: 20,
    paramValues: { ARTEX_POC_AUTH_HEADER: "   " },
    parameters,
  });
  assert.deepEqual(missing.missingRequired, ["ARTEX_POC_AUTH_HEADER"]);
  assert.deepEqual(missing.invalidParamNames, []);

  const invalid = buildVerifyReplayRequest({
    allowMutating: true,
    timeoutSeconds: 10,
    paramValues: { ARTEX_POC_AUTH_HEADER: "secret", BAD_NAME: "123" },
    parameters,
  });
  assert.deepEqual(invalid.missingRequired, []);
  assert.deepEqual(invalid.invalidParamNames, ["BAD_NAME"]);
  assert.deepEqual(invalid.request, {
    allow_mutating: true,
    timeout_seconds: 10,
    params: { ARTEX_POC_AUTH_HEADER: "secret" },
  });

  const cleanNoParams = buildVerifyReplayRequest({ allowMutating: false });
  assert.deepEqual(cleanNoParams.request, { allow_mutating: false, timeout_seconds: 15 });
});

test("completeness, verdict variants, and step target formatting", () => {
  assert.equal(pocCompletenessVariant("executable"), "default");
  assert.equal(pocCompletenessVariant("partial"), "secondary");
  assert.equal(pocCompletenessVariant("narrative_only"), "outline");

  assert.equal(verifyVerdictVariant("reproduced"), "destructive");
  assert.equal(verifyVerdictVariant("not_reproduced"), "secondary");
  assert.equal(verifyVerdictVariant("inconclusive"), "outline");

  assert.equal(formatPoCStepTarget(step()), "https://api.example.com/v1/orders?id=1002");
  assert.equal(
    formatPoCStepTarget({
      raw_target: "",
      scheme: "https",
      host: "2001:db8::1",
      port: 8443,
      path: "admin",
    }),
    "https://[2001:db8::1]:8443/admin",
  );
});

test("mock handler serves poc-bundle formats and validates verify-replay", async () => {
  const jsonResp = await mockHandle("GET", "/exploration/findings/f-2/poc-bundle?format=json");
  assert.equal(jsonResp.bundle.schema, "artex.poc_bundle.v1");
  assert.equal(jsonResp.bundle.completeness, "executable");
  assert.ok(jsonResp.bundle.steps.length >= 2);
  assert.ok(jsonResp.repro_py.includes("urllib.request"));
  assert.ok(jsonResp.repro_py.includes('os.environ.get("ARTEX_POC_AUTH_HEADER"'));
  assert.ok(jsonResp.repro_py.includes('"Authorization"'));
  assert.ok(jsonResp.repro_sh.includes("curl"));
  assert.ok(jsonResp.repro_sh.includes(`-H "Authorization: Bearer \${ARTEX_POC_AUTH_HEADER}"`));

  // Mutating POST finding f-12 includes request headers and body in generated demo scripts.
  const postResp = await mockHandle("GET", "/exploration/findings/f-12/poc-bundle?format=json");
  assert.ok(postResp.repro_py.includes("JdbcRowSetImpl"));
  assert.ok(postResp.repro_py.includes("data="));
  assert.ok(postResp.repro_py.includes('"Content-Type"'));
  assert.ok(postResp.repro_sh.includes("-d "));
  assert.ok(postResp.repro_sh.includes("JdbcRowSetImpl"));
  assert.ok(postResp.repro_sh.includes('-H "Content-Type:'));

  const pyDownload = await mockHandle("GET", "/exploration/findings/f-2/poc-bundle?format=python");
  assert.equal(pyDownload.filename, "finding-f-2-repro.py");
  assert.equal(pyDownload.mime, "text/x-python");

  const shDownload = await mockHandle("GET", "/exploration/findings/f-2/poc-bundle?format=shell");
  assert.equal(shDownload.filename, "finding-f-2-repro.sh");
  assert.equal(shDownload.mime, "text/x-shellscript");

  const zipDownload = await mockHandle("GET", "/exploration/findings/f-2/poc-bundle?format=zip");
  assert.equal(zipDownload.filename, "finding-f-2-poc.zip");
  assert.equal(zipDownload.mime, "application/zip");
  assert.ok(zipDownload.content instanceof Uint8Array);
  // Local file header starts with PK\x03\x04 and EOCD starts with PK\x05\x06.
  assert.deepEqual([...zipDownload.content.slice(0, 4)], [0x50, 0x4b, 0x03, 0x04]);
  assert.deepEqual([...zipDownload.content.slice(-22, -18)], [0x50, 0x4b, 0x05, 0x06]);
  const zipText = new TextDecoder().decode(zipDownload.content);
  assert.ok(zipText.includes("poc.json"));
  assert.ok(zipText.includes("repro.py"));
  assert.ok(zipText.includes("repro.sh"));
  assert.ok(zipText.includes("artex.poc_bundle.v1"));

  // Missing required auth parameter on IDOR finding f-2 fails cleanly.
  await assert.rejects(
    () => mockHandle("POST", "/exploration/findings/f-2/verify-replay", JSON.stringify({ allow_mutating: false })),
    /missing required parameter: ARTEX_POC_AUTH_HEADER/,
  );

  // Supplying the required parameter succeeds and returns per-step results.
  const verifyResp = await mockHandle(
    "POST",
    "/exploration/findings/f-2/verify-replay",
    JSON.stringify({
      allow_mutating: false,
      timeout_seconds: 15,
      params: { ARTEX_POC_AUTH_HEADER: "demo-token" },
    }),
  );
  assert.equal(verifyResp.verdict, "inconclusive");
  assert.equal(verifyResp.steps.length, jsonResp.bundle.steps.length);

  // Mutating finding f-12 requires allow_mutating: true.
  await assert.rejects(
    () => mockHandle("POST", "/exploration/findings/f-12/verify-replay", JSON.stringify({ allow_mutating: false })),
    /mutating/,
  );
  const mutatingOk = await mockHandle(
    "POST",
    "/exploration/findings/f-12/verify-replay",
    JSON.stringify({ allow_mutating: true }),
  );
  assert.equal(mutatingOk.verdict, "inconclusive");
});
