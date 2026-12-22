package api

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/cspgadget"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// ─────────────────────────────────────────────────────────────────────────────
// AutoAR as an MCP server (AI-Agent plan, Phase 4)
//
// Streamable-HTTP transport, stateless subset: every POST /mcp carries one
// JSON-RPC 2.0 message and gets one JSON response. Auth is a dedicated
// bearer token (settings: mcp_token) — rotated from the admin API; it grants
// read + whitelisted launch actions ONLY. There is no shell. The one tool that
// files a report externally (submit_finding) is admin-only and gated: it never
// auto-submits — every call must carry confirm=true — so the
// human-decides-every-submission rule stays enforced by the tool surface.
// ─────────────────────────────────────────────────────────────────────────────

const mcpTokenKey = "mcp_token"
const mcpLastUsedKey = "mcp_last_used"

var mcpLastUsedWritten atomic.Int64

// mcpTool describes one exposed tool in MCP's tools/list shape.
type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// obj builds a tool's input schema. "required" is left out when nothing is
// required: a JSON null there makes strict MCP clients (Claude Code) reject
// the whole tools/list, so none of the tools load.
func obj(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}
func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func strArrProp(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}
func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

// mcpEvidenceProp is the `evidence` argument of the finding tools. It is
// declared a string because some model providers refuse a tool whose schema
// has an untyped or multi-typed property; the handlers still accept an object
// or array from a client that sends one (see mcpEvidenceArg).
var mcpEvidenceProp = strProp("what was observed that proves it: the exact request, the response excerpt, the differential between two accounts. Plain text or JSON text. Kept on the finding (get_finding returns it, the dashboard shows it), capped at 60000 bytes. No personal data beyond what the PoC needs, and no live secrets — those go to found_secrets")

// Captured traffic: the request/response that proves a finding, shown in the
// dashboard as a replayable block. Sent alongside evidence; folded into the
// same stored JSON.
var mcpRequestProp = strProp("the raw HTTP request that proves the finding (request line, headers, body) — captured traffic, shown as a replayable Request pane on the finding")
var mcpResponseProp = strProp("the raw HTTP response that proves it (status line, headers, body excerpt) — shown as a Response pane next to the request")
var mcpCurlProp = strProp("a ready-to-run curl that reproduces the finding — shown as a copyable Reproduce block. Redact live secrets first")

var mcpTools = []mcpTool{
	{Name: "list_findings",
		Description: "List findings (the merged Findings tab: every scan hit from nuclei/zerodays/misconfig/takeover/secrets/... plus manual ones) with the AI review joined as `ai` (verdict, confidence, severity, reason, reportable, scope, human_verdict). Every finding carries exactly one of four labels in `stage`: not_reviewed (nobody judged it) | reportable (confirmed, not filed) | reported (filed: submitted/resolved/dup/wontfix) | not_reportable (false positive, rejected, or too low-impact). Filter by it with `stage`, set it with set_finding_stage. Finer detail lives on its own axis: how sure the AI was (`ai`), the raw workflow status (discovered/validated/drafted/approved/submitted/resolved/dup/rejected/wontfix) and the reminder (`remind=due`).",
		InputSchema: obj(map[string]any{
			"stage":    strProp("label: not_reviewed | reportable | reported | not_reportable (the four partition the list)"),
			"status":   strProp("filter by raw workflow status"),
			"ai":       strProp("AI label: reportable | true_positive | likely | needs_manual_review | false_positive | unreviewed | error"),
			"module":   strProp("source module: nuclei, zerodays, misconfig, dns-takeover, exposure, ..."),
			"scan_id":  strProp("only findings from this scan"),
			"target":   strProp("host filter: one host or domain and everything under it — \"example.com\" also returns findings on api.example.com. A URL, *.example.com or host:port is reduced to the hostname"),
			"host":     strProp("alias of target"),
			"q":        strProp("free text matched against every field of the finding and its AI review — title, host, program, platform, status, module, template, CVE, matched URL, notes, scan id, the model's reason and the drafted report (raw scanner evidence is excluded — short queries match its random tokens by accident). Several words all have to appear, but each may be in a different field"),
			"severity": strProp("critical | high | medium | low | info (the AI's severity when it has one)"),
			"platform": strProp("h1 | bc | ywh | it | bizone | sa | other"),
			"program":  strProp("program handle (e.g. alibaba, or \"h1 alibaba\"), case-insensitive; __none__ = findings with no program. Each row's program / platform / program_match (in, out, paused, related, guess) says which program the host belongs to"),
			"report":   strProp("1 = only findings with a report link, 0 = only findings without one"),
			"hide_closed": map[string]any{"type": "boolean",
				"description": "leave out rejected / dup / wontfix findings (the dashboard's default view); ignored when status is set"},
			"limit":  intProp("max rows (default 50, max 500)"),
			"offset": intProp("skip this many rows (paging)"),
		})},
	{Name: "scope_autopilot_status",
		Description: "Scope autopilot: when HackerOne/Bugcrowd/YesWeHack add an asset, the AI plans AutoAR scans for it, they launch (capped), and the AI reviews the results to Discord. Returns the config and recent runs (program, asset, scan type, status, findings, insight).",
		InputSchema: obj(map[string]any{"limit": intProp("max runs (default 30)")})},
	{Name: "rescan_digest_status",
		Description: "Continuous re-scan + periodic digest (an extension of the Monitor page). The re-scan re-runs a subdomain monitor target's scan on a configurable interval and/or when the monitor finds a new asset (reusing the normal scan path under a concurrency cap); the digest posts a periodic summary of new findings, monitor status changes and newly-covered hunt cells to the monitoring Discord channel. Both OFF by default. Returns the config, per-target re-scan state and when the next digest is due. Read-only — configure it on the dashboard.",
		InputSchema: obj(nil)},
	{Name: "get_finding",
		Description: "Load one finding by id, with its scanner evidence and the AI review (incl. the AI's draft report).",
		InputSchema: obj(map[string]any{"id": intProp("finding id")}, "id")},
	{Name: "retest_finding",
		Description: "Re-run a finding's stored PoC: replay its captured request / curl (falling back to the matched URL as a GET), compare the new response against the stored evidence signal (the extracted match tokens, else the stored status code), and record a timestamped verdict — still_reproducible | fixed | cannot_confirm — with a reproduction count (attempts N, reproduced M). The original evidence is never overwritten; each retest is appended to the finding's retest history, and reproduction_count accrues the reproduced count. A finding that no longer reproduces from an active state is auto-moved to the fixed state. Use after a program says it patched, or before re-submitting a stale finding. Replays go through the SSRF-guarded client; attempts are capped.",
		InputSchema: obj(map[string]any{
			"id":           intProp("finding id"),
			"max_attempts": intProp("how many times to replay the PoC (default 3, max 10)"),
		}, "id")},
	{Name: "import_scan_findings",
		Description: "Pull a finished scan's vulnerability hits into Findings now (queued). ai_review=true (default) also has the AI review medium+ hits; include_info also imports info-level nuclei detections.",
		InputSchema: obj(map[string]any{
			"scan_id":      strProp("scan id"),
			"ai_review":    map[string]any{"type": "boolean", "description": "run the AI review after import (default true)"},
			"include_info": map[string]any{"type": "boolean", "description": "also import info-level detections"},
		}, "scan_id")},
	{Name: "create_finding",
		Description: "Add a finding to the pipeline. No submission — bookkeeping only. Capture the proving traffic with request/response/curl so the finding carries a replayable PoC.",
		InputSchema: obj(map[string]any{
			"title": strProp("short title"), "platform": strProp("h1/bc/ywh/bizone/other"),
			"severity": strProp("critical/high/medium/low/info"), "host": strProp("affected host"),
			"program": strProp("program handle"), "cve": strProp("CVE id if any"),
			"status": strProp("initial status (default discovered)"), "cvss": map[string]any{"type": "number", "description": "CVSS score 0-10"},
			"matched_at": strProp("exact URL/endpoint"), "notes": strProp("free notes"),
			"report_md": strProp("report draft (markdown)"), "report_ref": strProp("platform report id/URL"),
			"evidence": mcpEvidenceProp, "request": mcpRequestProp, "response": mcpResponseProp, "curl": mcpCurlProp,
		}, "title")},
	{Name: "update_finding",
		Description: "Edit any field of a finding (only the fields you pass change; \"\" clears a text field): title, host, cve, program, platform, severity, cvss, status, notes, report_ref, matched_at, report_md, evidence (replaces the stored evidence), and the captured traffic request/response/curl (folded into the stored evidence). After it is reported: platform_status, bounty, currency, and collaborators (who shares it and their % of the bounty; the list replaces the old one, your share is what is left).",
		InputSchema: obj(map[string]any{
			"id": intProp("finding id"), "title": strProp("title"), "host": strProp("host"), "cve": strProp("CVE id"),
			"program": strProp("program handle"), "platform": strProp("h1/bc/ywh/bizone/other"),
			"severity": strProp("critical/high/medium/low/info"), "cvss": map[string]any{"type": "number", "description": "0-10"},
			"status": strProp("discovered/validated/drafted/approved/submitted/resolved/dup/rejected/wontfix"),
			"notes":  strProp("notes"), "report_ref": strProp("platform report id/URL"), "matched_at": strProp("exact URL"),
			"report_md":       strProp("full report markdown (replaces the stored report)"),
			"evidence":        mcpEvidenceProp,
			"request":         mcpRequestProp,
			"response":        mcpResponseProp,
			"curl":            mcpCurlProp,
			"platform_status": strProp("where the report stands on the platform: " + strings.Join(db.PlatformStatuses, "/") + " (\"\" clears)"),
			"bounty":          map[string]any{"type": "number", "description": "bounty paid or awarded, 0 clears"},
			"currency":        strProp("three-letter currency of the bounty, e.g. USD"),
			"collaborators": map[string]any{"type": "array", "description": "who shares the finding: [{name, split}] with split in percent (all together at most 100); [] removes them",
				"items": map[string]any{"type": "object", "properties": map[string]any{"name": strProp("collaborator"), "split": map[string]any{"type": "number", "description": "percent of the bounty"}}}},
		}, "id")},
	{Name: "delete_findings",
		Description: "Permanently delete findings (and their AI review). Pass `ids` for an explicit set, OR the list filters to delete everything they match — e.g. {\"stage\":\"not_reportable\"} clears the not-reportable pile, {\"scan_id\":\"...\"} drops one scan's hits. At least one filter is required; there is no delete-everything. A later scan that sees the same hit recreates it; manual findings are gone for good.",
		InputSchema: obj(map[string]any{
			"ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "finding ids (max 1000); omit to delete by filter"},
			"stage":    strProp("delete every finding with this label: not_reviewed | reportable | reported | not_reportable"),
			"status":   strProp("delete every finding with this raw status"),
			"severity": strProp("delete every finding at this severity"),
			"module":   strProp("delete every finding from this source module"),
			"program":  strProp("delete every finding for this program handle"),
			"scan_id":  strProp("delete every finding from this scan"),
			"target":   strProp("delete every finding under this target domain"),
			"q":        strProp("delete every finding matching this free-text search"),
		})},
	{Name: "send_finding_to_discord",
		Description: "Post a finding with its report (stored report, else the AI draft) to the Discord findings channel.",
		InputSchema: obj(map[string]any{"id": intProp("finding id")}, "id")},
	{Name: "set_finding_reminder",
		Description: "Set or clear a revisit reminder on a finding (e.g. a CVE a program only accepts 30-90 days after publication). days>0 schedules it that many days out (capped at 365); days=0 clears it. When due, it posts to the findings Discord and the dashboard notification bell, then clears. A reminder is its own axis — it does not change the finding's label; list_findings remind=due selects the ones that have come due.",
		InputSchema: obj(map[string]any{
			"id":   intProp("finding id"),
			"days": intProp("days from now (1-365); 0 clears the reminder"),
		}, "id", "days")},
	{Name: "list_scans",
		Description: "Scans, active first (queued, running, paused — a queued scan is waiting for a free scan slot and starts on its own), then finished ones, newest first. Each row: scan_id, type, target, status, name, description. The first line counts running and queued scans.",
		InputSchema: obj(map[string]any{
			"limit":  intProp("max rows (default 20, max 200)"),
			"status": strProp("active | finished | queued | running | paused | completed | failed | cancelled | timed_out"),
		})},
	{Name: "scan_detail",
		Description: "One scan row by scan_id (status, command, timestamps). A queued scan carries `queue` (its position and the slot count). Nuclei scans also carry the template(s) they ran: id, name, severity and the YAML source.",
		InputSchema: obj(map[string]any{"scan_id": strProp("scan id")}, "scan_id")},
	{Name: "scan_results",
		Description: "A scan's results, including a running scan's results so far (nuclei findings are stored the moment they match). Global sweeps read their on-disk JSONL hits; other scans return their stored result rows with severity, module and source file, plus the scan status. Optional template substring filter (template id/name, or finding text); returns capped rows + total count. For a csp_gadget scan: hosts ranked top/high/medium/low with the CSP line, matched script URLs, gadget probe responses and a hunt_hint (template filters on tier, host or signal) — candidates, not findings.",
		InputSchema: obj(map[string]any{
			"scan_id":  strProp("scan id"),
			"template": strProp("optional substring filter on template id/name"),
			"limit":    intProp("max rows to return (default 20, max 100)"),
		}, "scan_id")},
	{Name: "scope_check",
		Description: "Is a host in scope, and for which program? (in/out/paused/unknown).",
		InputSchema: obj(map[string]any{"host": strProp("hostname or URL")}, "host")},
	{Name: "write_finding_report",
		Description: "Generate (or return the stored) submission-report draft for a finding — uses the AI review's draft when there is one, else writes ONLY from platform evidence (gaps stay [NOT PROVIDED]). regenerate=true writes a fresh one. Editing/saving via the Findings page; the platform never submits.",
		InputSchema: obj(map[string]any{
			"id":         intProp("finding id"),
			"regenerate": map[string]any{"type": "boolean", "description": "ignore the stored report and AI draft"},
		}, "id")},
	{Name: "clientside_results",
		Description: "What a client-side scan (run_scan type=clientside) found: JS files ranked as leads (a DOM XSS source and sink in the same file first, third-party hosts flagged), masked JS secrets, counts per pattern class (DOM XSS sources/sinks/flows, open-redirect sinks, postMessage listeners and '*' targets, prototype pollution, eval/new Function, credentials in storage), then the rows. Candidates only — trace each flow in the JS before calling it a bug.",
		InputSchema: obj(map[string]any{
			"scan_id":      strProp("client-side scan id (from run_scan)"),
			"kind":         map[string]any{"type": "string", "enum": []string{"all", "secrets", "sinks"}, "description": "all (default), secrets only, or client-side sinks only"},
			"min_severity": map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high"}, "description": "row floor (default info — sources alone are info)"},
			"pattern":      strProp("substring filter on class, file or match, e.g. postMessage, innerHTML, aws"),
			"leads":        intProp("JS files to rank (default 15, max 50)"),
			"limit":        intProp("rows to list (default 40, max 200)"),
			"js_urls":      map[string]any{"type": "boolean", "description": "also list the collected JS file URLs (up to 200)"},
		}, "scan_id")},
	{Name: "identity_diff",
		Description: "Identity-diff two captured HTTP exchanges for IDOR / BOLA / BFLA. Give exchange A and exchange B — each a raw request (and its response) — as the attacker/victim pair (A = request with one identity aimed at the other party's object; B = that object's owner reading their own). Returns: identity-sameness (same or different auth identity, by Authorization + session cookies, reported as booleans + short non-reversible fingerprints), endpoint-sameness (same method + path template, object ids/query ignored), which object-id parameters differ (names/paths), a JSON response field diff classified per key-path as same/different/only-in-A/only-in-B with COUNTS, and a conservative verdict none|possible|likely with a one-line rationale. PRIVACY: never returns tokens, cookies, passwords or actual field values — only names, key-paths, counts, booleans and fingerprints (member-safe). Pass exchanges inline, or finding_a/finding_b to diff two findings' captured traffic. show_object_ids=true additionally reveals id-like, non-secret object-reference values (the ids under test), never tokens/PII.",
		InputSchema: obj(map[string]any{
			"request_a":       strProp("exchange A: raw HTTP request (request line, headers, body) — the request whose authorization you are testing"),
			"response_a":      strProp("exchange A: raw HTTP response (status line, headers, body)"),
			"request_b":       strProp("exchange B: raw HTTP request — the baseline (the object owner reading their own object)"),
			"response_b":      strProp("exchange B: raw HTTP response"),
			"label_a":         strProp("optional label for A, e.g. \"account A (attacker)\""),
			"label_b":         strProp("optional label for B, e.g. \"account B (victim)\""),
			"finding_a":       intProp("optional: finding id to take exchange A's captured request/response from instead of inline"),
			"finding_b":       intProp("optional: finding id for exchange B's captured traffic"),
			"show_object_ids": boolProp("also show id-like, non-secret object-reference values (the ids under test); never tokens, cookies or PII. Default false"),
		})},
	{Name: "run_scan",
		Description: "Launch a whitelisted scan and get its scan id. Types — " + mcpScanTypeHelp() + ". Dashboard spellings (dns-takeover, js-endpoints) work too. Per-target types run the dashboard's own /scan handlers with the same target validation. Intrusive options (DoS tests, write tests, server file paths) are not exposed. No submissions, no shell.",
		InputSchema: obj(map[string]any{
			"type":        map[string]any{"type": "string", "enum": mcpScanTypeNames(), "description": "scan type"},
			"target":      strProp("domain, host, URL, bucket, owner/repo or org — whatever the type takes (blank ports = whole corpus)"),
			"root":        strProp("alias of target (older clients)"),
			"template":    strProp("nuclei template path/ID or raw YAML (type=nuclei)"),
			"hosts":       strProp("type=nuclei: comma-separated product words (e.g. 'gitlab' or 'zoneminder,zm') — runs only on live hosts whose tech/title/server fingerprint matches, in minutes, outside the full-sweep queue. Prefer this over a full sweep."),
			"max_hosts":   intProp("type=nuclei with hosts: cap on matched hosts (default 2000, max 5000)"),
			"private":     map[string]any{"type": "boolean", "description": "admin token only: make the scan private — it and its findings are hidden from members"},
			"targeted":    map[string]any{"type": "boolean", "description": "type=nuclei: auto-target by the template's own technology tags — run only on live hosts whose fingerprint matches (minutes, outside the full-sweep queue). Use when you don't want to name the product yourself."},
			"queue":       map[string]any{"type": "boolean", "description": "type=nuclei without hosts: wait behind a running full-corpus sweep instead of failing"},
			"corpus":      map[string]any{"type": "boolean", "description": "type=ports with a blank target: confirm a scan of EVERY live host of EVERY program in the database (it has no scope filter). Omit it and give a root domain in target to stay in one program's scope"},
			"mode":        strProp("nuclei_target: full | cves | panels | default-logins | vulnerabilities; asr: 1-5"),
			"skip_ffuf":   map[string]any{"type": "boolean", "description": "domain_run / subdomain_run: skip the FFuf phase"},
			"cves":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "zerodays: only these CVE checks"},
			"region":      strProp("s3 / s3_bucket: AWS region, e.g. us-east-1"),
			"no_verify":   map[string]any{"type": "boolean", "description": "docker: never let TruffleHog test found keys against their provider (use when the program forbids using leaked credentials; keys from namespaces not clearly the target's are never tested anyway)"},
			"namespaces":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "docker: namespaces you know belong to the target (e.g. a company account named differently from its domain); acme = Docker Hub, ghcr.io/acme = GitHub owner on GHCR, quay.io/acme = Quay; scanned as confirmed"},
			"name":        strProp("short human title shown on the dashboard, e.g. 'Smarty CVE-2026-82531 sweep' (always set one; nuclei defaults to the template's info.name)"),
			"description": strProp("optional notes: why this scan was launched, what to look for"),
		}, "type")},
	{Name: "bulk_scan",
		Description: "Run the docker exposure scan (run_scan type=docker) across EVERY in-scope, non-paused target of a whole platform at once — one scan per distinct in-scope root domain. platform is cantina | hackerone (h1) | bugcrowd (bc) | yeswehack (ywh) | intigriti (it) | bizone | immunefi | sa; add program to limit it to one program's targets. Targets come from the synced scope inventory (in-scope, present, web assets), each gated through scope_check so out-of-scope, excluded and paused/closed programs are skipped. Reuses the normal run_scan path, so every scan shares the scan-slot pool / queue (AUTOAR_MAX_CONCURRENT_SCANS) and nothing runs unbounded; the batch itself is capped and the extra reported. Returns the enqueued scan ids. For one target use run_scan type=docker.",
		InputSchema: obj(map[string]any{
			"platform":  strProp("platform to sweep: cantina | hackerone (h1) | bugcrowd (bc) | yeswehack (ywh) | intigriti (it) | bizone | immunefi | sa"),
			"program":   strProp("optional program handle: only that program's in-scope targets"),
			"limit":     intProp("optional cap on how many scans to enqueue this call (1..the built-in batch cap); lower it to scan fewer at a time"),
			"no_verify": boolProp("docker: never let TruffleHog test found keys against their provider (for programs that forbid using leaked credentials) — applied to every enqueued scan"),
		}, "platform")},
	{Name: "pocday_status",
		Description: "PoC-day pipeline state: recent runs (CVE → template source official/PR/AI → hosts targeted → hits, with PoC→result timing), queue, host-fingerprint coverage, PoC firehose stats and the AI template budget.",
		InputSchema: obj(map[string]any{"limit": intProp("max runs (default 20)")})},
	{Name: "pocday_run",
		Description: "Race one radar-tracked CVE now: resolve an official or community template (PDCP, GitHub nuclei-templates PRs — AutoAR writes no templates itself), match fingerprinted hosts, run a targeted pass. With CVE scan approval on (the default) the run stops at awaiting_approval before anything is sent, until the operator approves the exact template on the CVE Radar page — agents cannot approve. Results land in Findings; nothing is submitted.",
		InputSchema: obj(map[string]any{"cve": strProp("CVE id, e.g. CVE-2026-12345")}, "cve")},
	{Name: "bulk_add_findings",
		Description: "Add many findings at once, each complete with its program, its links and its full report — the batch version of create_finding. Give findings[] (one object per finding) and/or text: a markdown document holding several write-ups, split on its shallowest heading level, where each block's whole markdown becomes that finding's report and \"Host:\" / \"Program:\" / \"Severity:\" / \"Report:\" / \"PoC:\" lines under the heading fill the fields. defaults fills anything a row left empty (one program for the whole batch), and a row that still names no program gets the one its host resolves to. A row whose title+host already exists is reported as a duplicate and NOT written, unless allow_duplicates is set. Use dry_run:true first to see exactly what would be created.",
		InputSchema: obj(map[string]any{
			"findings": map[string]any{"type": "array", "description": "findings to add (max 200). Fields per row: title (required), host, program, platform, severity, cvss, cve, status, matched_at, notes, evidence, report_ref, poc_ref, report_md",
				"items": obj(map[string]any{
					"title": strProp("short title"), "host": strProp("affected host"),
					"program": strProp("program handle, or the label form \"ywh acme\""), "platform": strProp("h1/bc/ywh/it/bizone/other"),
					"severity": strProp("critical/high/medium/low/info"), "cvss": map[string]any{"type": "number", "description": "0-10"},
					"cve": strProp("CVE id"), "status": strProp("pipeline status (default discovered)"),
					"matched_at": strProp("exact URL/endpoint"), "notes": strProp("short free note (searchable)"),
					"evidence":   mcpEvidenceProp,
					"report_ref": strProp("platform report id/URL"), "poc_ref": strProp("PoC/repro URL"),
					"report_md": strProp("the full report markdown"),
				}, "title")},
			"text":             strProp("a markdown document with several write-ups, one per heading"),
			"defaults":         obj(map[string]any{"program": strProp("program handle for every row that has none"), "platform": strProp("platform for every row that has none"), "host": strProp("host for every row that has none"), "status": strProp("status for every row that has none"), "severity": strProp("severity for every row that has none"), "source": strProp("source tag (default manual)")}),
			"dry_run":          boolProp("parse and check without writing"),
			"allow_duplicates": boolProp("write rows whose title+host already exists"),
		})},

	{Name: "set_finding_label",
		Description: "Move one or many findings. Normal use is `label` — the four the dashboard shows: not_reviewed | reportable | reported | not_reportable. For the states the labels don't expose, set the raw `status` (discovered/validated/drafted/approved/submitted/resolved/dup/rejected/wontfix) and/or operator `verdict` (true_positive|likely|needs_manual_review|needs_more_impact|false_positive) directly. The reminder is a separate axis (set_finding_reminder). Replaces set_finding_stage / update_finding_status / set_finding_verdict / bulk_update_findings.",
		InputSchema: obj(map[string]any{
			"id":         intProp("one finding id"),
			"ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "many finding ids (max 1000)"},
			"label":      strProp("not_reviewed | reportable | reported | not_reportable"),
			"status":     strProp("raw workflow status (escape hatch for drafted/approved/resolved/...)"),
			"verdict":    strProp("operator verdict (escape hatch): true_positive|likely|needs_manual_review|needs_more_impact|false_positive, or empty to clear"),
			"report_ref": strProp("platform report id/URL, when status records a submission"),
			"notes":      strProp("free note"),
		})},
	{Name: "review_findings",
		Description: "Have the AI look at findings, sync platform reports, or list submissions. action=ai: the quick model review of ONE finding now (id; uses one unit of the daily budget). action=agent: the tool-backed agent validation of one or many (ids, max 25). action=sync: pull submitted reports from all configured H1/YWH accounts and import them as findings (no args needed). action=submissions: list tracked platform submissions (optional platform, status filters; members do not see bounty amounts).",
		InputSchema: obj(map[string]any{
			"action":   strProp("ai | agent | sync | submissions"),
			"id":       intProp("finding id (action=ai)"),
			"ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "finding ids (action=agent, max 25)"},
			"platform": strProp("h1 | bc | ywh filter (action=submissions)"),
			"status":   strProp("status filter (action=submissions)"),
		}, "action")},
	{Name: "submit_finding",
		Description: "Admin-only, gated one-click submission of a finding to YesWeHack, Bugcrowd or Intigriti via that platform's researcher API, using the admin-configured submission token in Settings (YWH_SUBMIT_API_TOKEN / BUGCROWD_SUBMIT_API_TOKEN / INTIGRITI_SUBMIT_API_TOKEN, each a {file:...}/{env:...} reference resolved only at submit time — the raw token is never stored, logged or returned). Submitting files the report on the operator's behalf, so this NEVER auto-submits: call once without confirm to see exactly what would be filed, then resend with confirm=true to actually submit. On success the report is recorded in the Submissions view and the finding is marked submitted. HackerOne is not here — it submits through the account-token flow. Returns a clear error when no token is configured or confirm is not set.",
		InputSchema: obj(map[string]any{
			"id":       intProp("finding id to submit"),
			"platform": strProp("ywh | bc | it (defaults to the finding's platform)"),
			"program":  strProp("program handle to file against (defaults to the finding's program)"),
			"confirm":  boolProp("must be true to actually submit — without it the call only previews and refuses"),
		}, "id")},
	{Name: "money",
		Description: "Money Management — portfolio overview, sync balances, manage accounts and transactions. action=overview (all accounts, holdings, net worth, FX rates) | sync (force-refresh one or all sources: source=binance|bybit|h1|ywh|egx|all; egx reprices the Thndr EGX holdings from 15-min delayed quotes) | accounts (list money accounts) | add_transaction (record income/expense: entry, type, amount, currency, date, optional account/platform) | add_account (upsert a manual account by name: name, currency, balance, type) | import_relay (import a normalized Binance/Bybit account and Deposit/Withdrawal history fetched locally; payload={source,account,transactions}) | import_qnb_statement (import a QNB Bebasata account statement: content_base64 = the .xls file base64-encoded; duplicates are skipped) | statement_status (QNB statement freshness: last import, days since, whether the monthly import is due).",
		InputSchema: obj(map[string]any{
			"action":         strProp("overview | sync | accounts | add_transaction | add_account | import_relay | import_qnb_statement | statement_status"),
			"source":         strProp("sync source: binance | bybit | h1 | ywh | egx | all (action=sync)"),
			"payload":        map[string]any{"type": "object", "description": "local relay payload: source=binance|bybit, canonical USDT crypto account, and normalized transactions with stable external_id values (action=import_relay)"},
			"content_base64": strProp("the QNB Bebasata account statement (.xls) base64-encoded, at most 5 MB (action=import_qnb_statement)"),
			"entry":          strProp("transaction description (action=add_transaction)"),
			"type":           strProp("transaction type: Bounty | Crypto | Stocks | Transfer | Expense (action=add_transaction)"),
			"amount":         map[string]any{"type": "number", "description": "signed or unsigned amount; expense/withdrawal types are always stored negative (action=add_transaction)"},
			"currency":       strProp("currency code: USD | EUR | EGP | USDT (action=add_transaction or add_account)"),
			"date":           strProp("transaction date YYYY-MM-DD (action=add_transaction; default today)"),
			"account":        strProp("account name to attribute the transaction to (action=add_transaction; optional)"),
			"platform":       strProp("transaction source platform, e.g. h1, ywh, binance, bybit, nsave (action=add_transaction; optional)"),
			"name":           strProp("account name (action=add_account)"),
			"balance":        map[string]any{"type": "number", "description": "account balance (action=add_account)"},
			"acct_type":      strProp("account type: bounty | crypto | stocks | cash (action=add_account)"),
		}, "action")},
	mcpTasksTool,
	{Name: "scan_control",
		Description: "Control a running or paused scan by scan_id. action=cancel | pause | resume | edit. edit sets the dashboard title/description (name, description; omit to keep, empty string clears).",
		InputSchema: obj(map[string]any{
			"action":      strProp("cancel | pause | resume | edit"),
			"scan_id":     strProp("scan id"),
			"name":        strProp("new title (action=edit)"),
			"description": strProp("new description (action=edit)"),
		}, "action", "scan_id")},
	{Name: "settings",
		Description: "Dashboard settings and stored secrets. action=list (all keys, secret-shaped values masked) | get (one, masked) | set (write; the auth JWT secret and the MCP token can never be set; AUTOAR_MAX_CONCURRENT_SCANS=1..50 changes how many scans run at once, live) | reveal (one UNMASKED value for use in a request — allowlisted to persisted keys, audited).",
		InputSchema: obj(map[string]any{
			"action": strProp("list | get | set | reveal"),
			"key":    strProp("setting key, e.g. GITHUB_TOKEN, CVE_RADAR"),
			"value":  strProp("new value for action=set (empty clears)"),
		}, "action")},
	{Name: "accounts",
		Description: "Stored bug-bounty platform accounts (YesWeHack / HackerOne / Bugcrowd / Cantina). action=list (no secrets: id, platform, label, username, email, enabled; optional platform filter) | reveal (full UNMASKED credentials for one account id — username, email, token, password, totp_secret; audited).",
		InputSchema: obj(map[string]any{
			"action":   strProp("list | reveal"),
			"platform": strProp("optional platform filter (action=list): yeswehack | hackerone | bugcrowd | cantina"),
			"id":       intProp("account id (action=reveal)"),
		}, "action")},
	{Name: "credentials",
		Description: "Program test credentials in the Credentials Manager. action=list (claimed rows, REDACTED; filter by platform/program) | set (store a credential you were GIVEN — platform, program_slug, program_title, login, secret, optional account_id/pool_name/note; audited, value never echoed) | reveal (full UNMASKED login+secret for one row id OR program slug; audited). Does NOT add the program to the catalog — use programs action=add for that.",
		InputSchema: obj(map[string]any{
			"action":        strProp("list | set | reveal"),
			"platform":      strProp("platform filter / the credential's platform"),
			"program":       strProp("program slug/handle (list filter, or reveal-by-program)"),
			"program_slug":  strProp("program handle the credential is for (action=set)"),
			"program_title": strProp("human program name (action=set)"),
			"account_id":    intProp("operator account that holds it (action=set)"),
			"pool_name":     strProp("which credential set, when a program grants several (action=set; re-using edits)"),
			"login":         strProp("username / email (action=set)"),
			"secret":        strProp("password / token (action=set)"),
			"note":          strProp("free text kept with the credential (action=set)"),
			"id":            intProp("credential row id (action=reveal)"),
		}, "action")},
	{Name: "notifications",
		Description: "The dashboard's in-app notification feed (the bell). action=list (feed + unread count; optional limit) | create (push one to the operator — title, optional body, optional link like /findings?id=123) | read (mark one id read, or all=true).",
		InputSchema: obj(map[string]any{
			"action": strProp("list | create | read"),
			"limit":  intProp("max rows (action=list; default 50, max 200)"),
			"title":  strProp("short title (action=create)"),
			"body":   strProp("optional detail (action=create)"),
			"link":   strProp("optional dashboard path (action=create)"),
			"id":     intProp("notification id (action=read)"),
			"all":    boolProp("mark every unread read (action=read)"),
		}, "action")},
	{Name: "monitor_targets",
		Description: "Monitor page, all five daemons. kind=subdomain (default) | port | hunter (track a HackerOne username's new resolved reports + reputation) | url (page-change watch) | js (JS-file watch per domain). action=list | add | remove | pause | resume | run (js) | files (js) | changes (kind-independent recent-change feed, optional domain + limit). add/resume mark the target running and start its daemon unless start=false. add args by kind: subdomain{domain, interval_seconds=86400, monitor_js}; port{target, interval_seconds=43200 (6/12/24h only), include_subdomains, top_ports}; hunter{username, interval_seconds=3600}; url{url, strategy=hash|regex, pattern}; js{domain, interval_seconds=86400, threads}. remove: subdomain by domain or id, url by url or id, port/hunter/js by id. pause/resume: by id (not js).",
		InputSchema: obj(map[string]any{
			"action":             strProp("list | add | remove | pause | resume | run | files | changes"),
			"kind":               strProp("subdomain (default) | port | hunter | url | js"),
			"id":                 intProp("target id (remove/pause/resume/run/files; port, hunter & js always use id)"),
			"domain":             strProp("root domain (kind=subdomain/js add; kind=subdomain remove; action=changes filter)"),
			"target":             strProp("domain/host/ip (kind=port add)"),
			"username":           strProp("HackerOne username (kind=hunter add)"),
			"url":                strProp("page URL (kind=url add/remove)"),
			"strategy":           strProp("hash | regex (kind=url add; default hash)"),
			"pattern":            strProp("regex pattern (kind=url add, strategy=regex)"),
			"interval_seconds":   intProp("check interval (action=add)"),
			"threads":            intProp("httpx threads (kind=js add; default 20)"),
			"monitor_js":         boolProp("also watch JS files (kind=subdomain add)"),
			"include_subdomains": boolProp("scan subdomains too (kind=port add)"),
			"top_ports":          strProp("naabu top-ports spec (kind=port add)"),
			"start":              boolProp("add/resume: start the daemon now (default true)"),
			"limit":              intProp("max rows (action=list/changes)"),
		}, "action")},
	{Name: "programs",
		Description: "Bug-bounty programs in the catalog. action=info (everything to hunt one program: scope, corpus subdomains, recent findings, HoF intel, your test creds redacted, live policy — platform h1|bc|ywh|it|sa + handle) | add (add a program by hand so findings on its hosts resolve — handle, platform, scope/out_of_scope are LITERAL, optional finding_id/company/url/offers_bounty) | accounts (which of your accounts can submit to a program — platform+handle or finding_id; check=true probes live on h1/ywh) | refresh_sa (re-import bugbounty.sa programs from Notion) | decisions (hunt/skip decisions, optional platform+program filter) | add_decision (record one: platform, program, decision, reason; optional reason_code/evidence/program_name) | intel (program intel labels/notes; platform+program for one, else all) | set_intel (platform, program, labels[], note).",
		InputSchema: obj(map[string]any{
			"action":        strProp("info | add | accounts | refresh_sa | decisions | add_decision | intel | set_intel"),
			"platform":      strProp("h1 | bc | ywh | it | sa"),
			"handle":        strProp("program handle/slug"),
			"program":       strProp("instead of platform+handle: \"h1 <handle>\" (the label findings show), or the handle with platform set"),
			"finding_id":    intProp("take platform+program (or an in-scope host) from this finding"),
			"company":       strProp("company name (action=add)"),
			"url":           strProp("program page URL (action=add)"),
			"scope":         strArrProp("in-scope entries (action=add; literal hosts / *.wildcards / URLs)"),
			"out_of_scope":  strArrProp("excluded entries (action=add)"),
			"offers_bounty": boolProp("paid program, default true (action=add)"),
			"check":         boolProp("probe each account live and persist (action=accounts; h1/ywh only)"),
			"decision":      strProp("the decision slug (action=add_decision)"),
			"reason":        strProp("one honest sentence (action=add_decision)"),
			"reason_code":   strProp("machine class, e.g. vdp_no_bounty (action=add_decision)"),
			"evidence":      strProp("finding ids / report refs / URLs (action=add_decision)"),
			"program_name":  strProp("display name (action=add_decision/set_intel)"),
			"labels":        strArrProp("intel labels (action=set_intel)"),
			"note":          strProp("intel note (action=set_intel)"),
		}, "action")},
	{Name: "cves",
		Description: "The CVE radar. action=lookup (one tracked CVE: CVSS, vector, CWE, PoC links, template/sweep state — cve) | list (tracked CVEs newest-first; filters q, poc, run=never|active|tried|ran, min_cvss, limit, offset) | actionable (PoC-confirmed web-reachable CVEs with no template and no sweep yet — the PoC-runner worklist; limit) | mark (admin: set a CVE's run state by hand — cve, mark=ran after you tested it yourself, never to put it back on the worklist, auto to go back to what the runs say).",
		InputSchema: obj(map[string]any{
			"action":   strProp("lookup | list | actionable | mark"),
			"cve":      strProp("CVE id (action=lookup | mark)"),
			"mark":     map[string]any{"type": "string", "enum": []string{"ran", "never", "auto"}, "description": "run state to set by hand (action=mark)"},
			"q":        strProp("substring of CVE id/description (action=list)"),
			"poc":      boolProp("true = public PoC only, false = none (action=list)"),
			"run":      map[string]any{"type": "string", "enum": []string{"never", "active", "tried", "ran"}, "description": "run-history filter (action=list)"},
			"min_cvss": map[string]any{"type": "number", "description": "minimum CVSS (action=list)"},
			"limit":    intProp("max rows"),
			"offset":   intProp("rows to skip (action=list)"),
		}, "action")},
	{Name: "corpus",
		Description: "The recon corpus. action=assets (newest discovered assets in the last N hours — hours default 168, limit) | ports (open ports known for a host — host substring) | filter (live hosts matching a tech/URL substring, the PoC-runner target selector — pattern like joomla/splunk//com_os_cck/, limit; returns urls + fingerprints) | domains (root domains with subdomain/live counts) | subdomains (all known subdomains of a domain; live=true returns live hosts with status).",
		InputSchema: obj(map[string]any{
			"action":  strProp("assets | ports | filter | domains | subdomains"),
			"hours":   intProp("lookback window (action=assets; default 168)"),
			"limit":   intProp("max rows"),
			"host":    strProp("hostname substring (action=ports)"),
			"pattern": strProp("tech/URL substring (action=filter)"),
			"domain":  strProp("root domain (action=subdomains)"),
			"live":    boolProp("only live hosts, with status (action=subdomains)"),
		}, "action")},
	{Name: "coverage",
		Description: "Hunt coverage — what has been tested where, so work is not repeated and gaps are visible; the operator watches it live on the dashboard's Coverage map. One cell is (host, area, class) with a result: clean (tested, nothing there) | finding | partial (started, not finished) | blocked (give reason, one of account | second-account | mfa | waf | captcha | payment | operator | tool | other, and the rest in detail — a blocked row without a reason is refused) | retry (the operator cleared the blocker: test it again) | skipped (the operator decided not to test it: leave it alone). action=record (rows[], max 300 — record a cell as partial when you start it and its result when you finish, including what came back clean; reporting a cell again counts a run, and partial/blocked never replace a stored clean/finding) | todo (cells that need work for a target or program: retry first, then partial, then blocked) | list (cells, most recent first; filters target, host, class, result, program, session) | summary (per host: which classes were tested and how each went; same filters) | gaps (target = a root domain in the corpus: its live hosts nothing was tested on, plus for each class in classes[] the hosts with no clean/finding cell) | map (the Coverage-map view for a program: platform + handle, or target) | resolve (clear a blocked cell by id so agents retry it; optional note) | skip (mark an open cell won't-do by id; optional note).",
		InputSchema: obj(map[string]any{
			"action":   strProp("record | list | summary | gaps | todo | map | resolve | skip"),
			"id":       intProp("cell id (action=resolve/skip)"),
			"note":     strProp("why unblocked / won't-do (action=resolve/skip)"),
			"platform": strProp("program platform (action=map)"),
			"handle":   strProp("program handle (action=map)"),
			"rows": map[string]any{"type": "array", "description": "cells to record (action=record)",
				"items": obj(map[string]any{
					"host":   strProp("host that was tested (a URL is reduced to its hostname)"),
					"area":   strProp("endpoint or feature, e.g. /v2/invoices/{id} or \"password reset\"; omit for the host as a whole"),
					"class":  strProp("what was tested, as a short slug: idor, sqli, xss, ssrf, auth-bypass, race, business-logic, recon, ..."),
					"result": strProp("clean | finding | partial | blocked (retry and skipped are set by the operator)"),
					"reason": strProp("required when result=blocked — what it waits on: account (needs an account) | second-account (needs a 2nd account) | mfa (2FA/OTP/verification) | waf (WAF/bot protection/rate limit) | captcha | payment (payment/paid plan/KYC) | operator (needs info or a decision from the operator) | tool (tool or environment error) | other"),
					"detail": strProp("one line: what was tried and what came back, or why it was blocked"),
				}, "host", "class", "result")},
			"defaults": obj(map[string]any{"host": strProp("host for rows that name none"), "program": strProp("program handle"), "platform": strProp("h1/bc/ywh/it/bizone/other"),
				"source": strProp("who records it (default mcp)"), "agent": strProp("model or skill that did the testing"), "session": strProp("hunt session id")}),
			"target":  strProp("a domain and everything under it (list/summary), or the root domain to find gaps in (action=gaps)"),
			"host":    strProp("exact host (list/summary)"),
			"class":   strProp("class filter (list/summary)"),
			"result":  strProp("result filter (list/summary)"),
			"program": strProp("program handle filter (list/summary)"),
			"session": strProp("hunt session filter (list/summary)"),
			"classes": strArrProp("classes to check every live host for (action=gaps)"),
			"limit":   intProp("max rows / hosts (list default 200; gaps default 200)"),
			"offset":  intProp("rows to skip (action=list)"),
		}, "action")},
	{Name: "apk_recon",
		Description: "Static APK recon for an operator-supplied Android app — the same static analysis the dashboard's APK auditor does, shaped for the agent instead of the browser. Give ONE of path (an absolute .apk/.xapk/.apkm on the AutoAR host) or base64 (the APK bytes inline). Unzips and parses the binary AndroidManifest, dex string pools and text resources and returns: package/version/min+targetSdk, debuggable/allowBackup, permissions + the dangerous subset, components (activities/services/receivers/providers) with exported inference (explicit android:exported, or implicit when an intent-filter is present) and their permissions, deep-link handlers (scheme/host/path per exported component — the injectable entry points), embedded endpoints (every http(s) URL), and embedded secrets (AWS/Google/Stripe/GitHub/SendGrid/Mailgun/Slack/JWT/private-key/hardcoded password|token) REDACTED to a prefix + length. Static only — no device automation and no live ADB (a follow-up); nothing in the APK is executed and the APK is treated as untrusted data. To verify a redacted secret, read its raw value from the named file. Use it to map a mobile target's attack surface: exported components, deep links and leaked keys the web app never exposes.",
		InputSchema: obj(map[string]any{
			"path":   strProp("absolute path to a .apk / .xapk / .apkm / .apks on the host running AutoAR"),
			"base64": strProp("the APK bytes inline, base64-encoded (a data: URL prefix and whitespace are tolerated) — use when the file is not on the host"),
			"name":   strProp("optional display name for the app/file (defaults to the path's base name or upload.apk)"),
		})},
	{Name: "found_secrets",
		Description: "Credentials, keys and tokens the TARGET leaked and a hunt found (a key in a JS bundle, a token from a debug endpoint) — not the test logins a program gives you; those are `credentials`. A leaked key is informational until it is shown to work, so each row tracks that: status unverified | valid | invalid | revoked | reported, and `access` = what it was shown to reach. action=add (kind, name, secret, plus host/location/login; the same value on the same host is stored once; audited, value never echoed) | list (REDACTED: a 4-char prefix and the length only; filters target, program, status, kind) | reveal (the full value for one id; audited) | update (id + status / access / finding_id / note / name / location) | delete (one id; audited). Store only what the proof needs, never a dump.",
		InputSchema: obj(map[string]any{
			"action":     strProp("add | list | reveal | update | delete"),
			"id":         intProp("row id (reveal / update / delete)"),
			"kind":       strProp("api_key | token | jwt | password | cookie | private_key | connection_string | other"),
			"name":       strProp("what it is, e.g. \"Stripe live key in main.js\" (action=add)"),
			"secret":     strProp("the value that was found (action=add)"),
			"login":      strProp("username or key id that goes with it (action=add)"),
			"host":       strProp("host it belongs to; taken from location when omitted (action=add)"),
			"location":   strProp("exact URL / file / response it was found in"),
			"program":    strProp("program handle (resolved from the host when omitted)"),
			"platform":   strProp("h1/bc/ywh/it/bizone/other"),
			"status":     strProp("unverified (default) | valid | invalid | revoked | reported"),
			"access":     strProp("what the secret was shown to reach, once verified"),
			"finding_id": intProp("the finding this secret belongs to"),
			"note":       strProp("free note"),
			"agent":      strProp("model or skill that found it (action=add)"),
			"session":    strProp("hunt session id (action=add)"),
			"target":     strProp("a domain and everything under it (action=list)"),
			"limit":      intProp("max rows (action=list; default 100)"),
			"offset":     intProp("rows to skip (action=list)"),
		}, "action")}, {Name: "test_accounts",
		Description: "Test accounts YOU hold on one target host — the attacker / victim / admin logins you registered (or were handed) to test IDOR, account takeover or privilege escalation. Save each one as soon as it exists, and list before you register: if the host already has accounts, sign in with them instead of making new ones. Not the logins a platform issues per program (those are `credentials`) and not keys the target leaked (`found_secrets`). action=add (host, login, secret, role, login_url, note; the program is resolved from the host; the same login on the same host updates that row — a new password replaces the old; audited, password never echoed) | list (passwords hidden; filters target = a domain and everything under it, program, role) | reveal (one id: login + password; audited) | delete (one id; audited).",
		InputSchema: obj(map[string]any{
			"action":    strProp("add | list | reveal | delete"),
			"id":        intProp("row id (reveal / delete)"),
			"host":      strProp("host the account lives on, e.g. app.example.com; taken from login_url when omitted (action=add)"),
			"login":     strProp("username or email of the account (action=add)"),
			"secret":    strProp("its password (action=add; omit for a passwordless or SSO-only account)"),
			"role":      strProp("attacker | victim | admin | user (default) | other"),
			"login_url": strProp("where it signs in, e.g. https://app.example.com/login (action=add)"),
			"note":      strProp("what is special about it: org/tenant id, plan, 2FA on/off, which inbox gets its mail (action=add)"),
			"program":   strProp("program handle (resolved from the host when omitted); list filter"),
			"platform":  strProp("h1/bc/ywh/it/bizone/other (action=add)"),
			"agent":     strProp("model or skill that created it (action=add)"),
			"session":   strProp("hunt session id (action=add)"),
			"target":    strProp("a domain and everything under it (action=list)"),
			"limit":     intProp("max rows (action=list; default 100)"),
			"offset":    intProp("rows to skip (action=list)"),
		}, "action")},
	{Name: "provision_accounts",
		Description: "Admin-only control surface for the gated+capped LIVE test-account provisioning adapter — it registers the HANDFUL of test accounts (attacker/victim/admin) authorized IDOR/ATO/identity testing needs on an in-scope target via its OWN signup flow, and stores each login in test_accounts. This is NOT mass creation: a HARD CAP of 5 accounts per target/hunt (the 6th is rejected), disabled unless AUTOAR_HUNT_ALLOW_SENSITIVE=1, requires explicit per-hunt operator approval, and refuses out-of-scope targets. On a CAPTCHA / bot challenge it PAUSES (needs_operator) and never solves or bypasses it. action=status (run_id, host: where the hunt stands against every gate and cap budget) | approve (run_id: grant this hunt's approval) | revoke (run_id) | run (run_id, host, role, login_url: provision ONE account now).",
		InputSchema: obj(map[string]any{
			"action":    strProp("status | approve | revoke | run"),
			"run_id":    strProp("the number of a hunt that AutoAR started, as hunt_runs shows it (required for every action)"),
			"host":      strProp("in-scope target host to provision on, e.g. app.example.com (action=run, status)"),
			"role":      strProp("attacker | victim | admin | user (default) | other (action=run)"),
			"login_url": strProp("signup / login URL when known (action=run)"),
			"approver":  strProp("who is approving (action=approve)"),
			"note":      strProp("free context (action=approve / run)"),
		}, "action")},
}

// mcpResult builds a tools/call result.
func mcpText(text string) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
}

func mcpJSON(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("%+v", v)
	}
	return string(b)
}

// mcpAliases collapses a family of single-purpose tools into one
// action-dispatched tool. The handler bodies below are unchanged and still
// keyed by their original names — only the ADVERTISED surface shrinks, so a
// client sees "settings" instead of four tools while every capability stays
// reachable. Adding a capability means adding an action here plus a case
// below, never a new entry in mcpTools.
var mcpAliases = map[string]map[string]string{
	"scan_control": {
		"cancel": "cancel_scan", "pause": "pause_scan", "resume": "resume_scan", "edit": "edit_scan",
	},
	"settings": {
		"list": "list_settings", "get": "get_setting", "set": "set_setting", "reveal": "reveal_setting",
	},
	"credentials": {
		"list": "list_credentials", "set": "set_credential", "reveal": "reveal_credential",
	},
	"accounts": {
		"list": "list_accounts", "reveal": "reveal_account",
	},
	"notifications": {
		"list": "list_notifications", "create": "create_notification", "read": "mark_notification_read",
	},
	"monitor_targets": {
		"list": "list_monitor_targets", "add": "add_monitor_target", "remove": "remove_monitor_target",
		"pause": "pause_monitor_target", "resume": "resume_monitor_target",
		"run": "run_monitor_target", "files": "files_monitor_target", "changes": "monitor_changes",
	},
	"programs": {
		"info": "program_info", "add": "add_program", "accounts": "program_accounts", "refresh_sa": "sa_refresh_programs",
		"decisions": "program_decisions", "add_decision": "program_add_decision", "intel": "program_intel", "set_intel": "program_set_intel",
	},
	"cves": {
		"lookup": "cve_lookup", "list": "list_cves", "actionable": "actionable_cves", "mark": "mark_cve",
	},
	"corpus": {
		"assets": "discovered_assets", "ports": "port_lookup", "filter": "corpus_filter",
		"domains": "list_domains", "subdomains": "list_subdomains",
	},
	"coverage": {
		"record": "record_coverage", "list": "list_coverage", "summary": "coverage_summary", "gaps": "coverage_gaps", "todo": "coverage_todo",
		"map": "coverage_map", "resolve": "coverage_resolve", "skip": "coverage_skip",
	},
	"found_secrets": {
		"add": "add_found_secret", "list": "list_found_secrets", "reveal": "reveal_found_secret",
		"update": "update_found_secret", "delete": "delete_found_secret",
	},
	"test_accounts": {
		"add": "add_test_account", "list": "list_test_accounts", "reveal": "reveal_test_account", "delete": "delete_test_account",
	},
	"provision_accounts": {
		"status": "provision_status", "approve": "provision_approve", "revoke": "provision_revoke", "run": "provision_run",
	},
	"security_lab": {
		"ssrf": "ssrf_payloads", "xss": "xss_payloads", "dorks": "recon_dorks",
		"takeover": "takeover_fingerprints", "keyhack": "keyhack_search",
	},
	"review_findings": {
		"ai": "ai_review_finding", "agent": "validate_findings", "sync": "sync_platform_reports",
		"submissions": "list_submissions",
	},
	"money": {
		"overview": "money_overview", "sync": "money_sync", "accounts": "money_accounts",
		"add_transaction": "money_add_transaction", "add_account": "money_add_account",
		"import_relay": "money_import_relay", "import_qnb_statement": "money_import_qnb_statement",
		"statement_status": "money_statement_status",
	},
	"tasks": {
		"list": "tasks_list", "get": "tasks_get", "add": "tasks_add",
		"update": "tasks_update", "note": "tasks_note", "link": "tasks_link_findings", "check": "tasks_check",
		"add_step": "tasks_add_step", "delete": "tasks_delete",
	},
}

// mcpAliasActions lists an umbrella tool's actions, sorted, for its schema and
// its error message.
func mcpAliasActions(name string) []string {
	acts := make([]string, 0, len(mcpAliases[name]))
	for a := range mcpAliases[name] {
		acts = append(acts, a)
	}
	sort.Strings(acts)
	return acts
}

// mcpCallTool executes one tool. Errors are tool RESULTS (isError), not
// transport errors — that's the MCP convention.
func mcpCallTool(name string, args map[string]any) map[string]any {
	return mcpCallToolRole(mcpRoleAdmin, name, args)
}

// mcpCallToolRole is mcpCallTool for a caller role: a member never reaches a
// private scan or a finding from one (see mcp_private.go). The tool allowlist
// itself is checked by the caller, on the name the client sent.
func mcpCallToolRole(role, name string, args map[string]any) map[string]any {
	if role != mcpRoleAdmin {
		if res := mcpMemberPrivateGuard(name, args); res != nil {
			return res
		}
	}
	if fn := mcpRoleTools[name]; fn != nil {
		// Reached here only from the in-process AI agent: fail safe to member rights.
		return fn(mcpRoleMember, "ai-agent", os.Getenv("AUTOAR_PUBLIC_URL"), args)
	}
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	getFloat := func(k string, def float64) float64 {
		if f, ok := args[k].(float64); ok {
			return f
		}
		return def
	}
	getInt := func(k string, def int) int {
		if f, ok := args[k].(float64); ok {
			return int(f)
		}
		return def
	}
	_ = db.Init()

	// Umbrella tools dispatch to the handler that already does the work.
	if actions, ok := mcpAliases[name]; ok {
		act := strings.ToLower(getStr("action"))
		target, ok := actions[act]
		if !ok {
			return mcpErr(fmt.Errorf("%s: action must be one of %s", name, strings.Join(mcpAliasActions(name), " | ")))
		}
		return mcpCallToolRole(role, target, args)
	}

	switch name {
	case "list_findings":
		limit := getInt("limit", 50)
		platform, program := getStr("platform"), getStr("program")
		// "h1 alibaba" is the label form the dashboard and triage show.
		if program != db.NoProgram && strings.Contains(program, " ") {
			if pl, pr := db.ProgramOf(program); pl != "other" {
				program = pr
				if platform == "" {
					platform = pl
				}
			}
		}
		report := getStr("report")
		if report != "" && report != "1" && report != "0" {
			return mcpErr(fmt.Errorf("report must be 1 or 0"))
		}
		hideClosed, _ := args["hide_closed"].(bool)
		rows, total, err := db.ListFindings(db.FindingFilter{Stage: getStr("stage"), Status: getStr("status"), AI: getStr("ai"), Module: getStr("module"),
			ScanID: getStr("scan_id"), Target: firstNonEmptyStr(getStr("target"), getStr("host")), Q: getStr("q"), Severity: getStr("severity"), Platform: platform,
			Program: program, Report: report, HideClosed: hideClosed, ExcludePrivate: role != mcpRoleAdmin,
			Limit: limit, Offset: getInt("offset", 0)})
		if err != nil {
			return mcpErr(err)
		}
		attachValidations(rows...)
		attachProgramURLs(rows...)
		return mcpText(fmt.Sprintf("%d finding(s) (total %d):\n%s", len(rows), total, mcpJSON(rows)))

	case "get_finding":
		f, err := db.GetFinding(int64(getInt("id", 0)))
		if err != nil {
			return mcpErr(err)
		}
		attachValidations(f)
		attachProgramURLs(f)
		return mcpText(mcpJSON(f))
	case "retest_finding":
		id := int64(getInt("id", 0))
		if id == 0 {
			return mcpErr(fmt.Errorf("id is required"))
		}
		rec, f, err := retestFinding(id, getInt("max_attempts", 0))
		if err != nil {
			return mcpErr(err)
		}
		auditActor("mcp", "finding.retest", fmt.Sprintf("#%d", id), fmt.Sprintf("%s %d/%d", rec.Verdict, rec.Reproduced, rec.Attempts))
		return mcpText(mcpJSON(map[string]any{"retest": rec, "finding": f}))
	case "scope_autopilot_status":
		runs, err := db.ListAutopilotRuns(getInt("limit", 30))
		if err != nil {
			return mcpErr(err)
		}
		if role != mcpRoleAdmin {
			runs = mcpAutopilotRunsView(runs)
		}
		return mcpText(mcpJSON(map[string]any{"config": loadAutopilotConfig(), "runs": runs}))
	case "rescan_digest_status":
		return mcpText(mcpJSON(rescanDigestStatus()))
	case "validate_findings":
		var ids []int64
		if raw, ok := args["ids"].([]any); ok {
			for _, x := range raw {
				if n, ok := x.(float64); ok && n > 0 {
					ids = append(ids, int64(n))
				}
			}
		}
		if len(ids) == 0 || len(ids) > findingValidateMaxBatch {
			return mcpErr(fmt.Errorf("ids: 1-%d finding ids", findingValidateMaxBatch))
		}
		if !brain.Available() {
			return mcpErr(fmt.Errorf("no AI provider key configured"))
		}
		queued := 0
		for _, id := range ids {
			if f, err := db.GetFinding(id); err == nil && f != nil && enqueueFindingValidation(id) {
				queued++
			}
		}
		return mcpText(fmt.Sprintf("%d finding(s) queued for agent validation — results land on each finding (get_finding → validation)", queued))

	case "create_finding":
		f := &db.Finding{Title: getStr("title"), Platform: getStr("platform"), Severity: strings.ToLower(getStr("severity")),
			Host: getStr("host"), Program: getStr("program"), CVE: strings.ToUpper(getStr("cve")), Status: getStr("status"),
			MatchedAt: getStr("matched_at"), Notes: getStr("notes"), ReportRef: getStr("report_ref"), Source: "mcp",
			Evidence: clipEvidence(mcpTrafficEvidence(args))}
		if f.Title == "" {
			return mcpErr(fmt.Errorf("title is required"))
		}
		if v, ok := args["cvss"].(float64); ok && v >= 0 && v <= 10 {
			f.CVSS = v
		}
		if f.Platform == "" {
			f.Platform = "other"
		}
		// PoC-gated severity: a High/Critical or reportable finding needs a PoC.
		if err := db.CheckPoCGate(f.Severity, f.Status, f.Evidence, f.PocRef); err != nil {
			return mcpErr(err)
		}
		if err := db.CreateFinding(f); err != nil {
			return mcpErr(err)
		}
		if md, _ := args["report_md"].(string); strings.TrimSpace(md) != "" {
			_ = db.UpdateFindingReport(f.ID, md)
		}
		return mcpText("created finding #" + fmt.Sprint(f.ID))

	case "update_finding":
		id := int64(getInt("id", 0))
		var e db.FindingEdit
		strField := func(k string) *string {
			if v, ok := args[k].(string); ok {
				return &v
			}
			return nil
		}
		e.Title, e.Host, e.CVE, e.Program, e.Platform = strField("title"), strField("host"), strField("cve"), strField("program"), strField("platform")
		e.Severity, e.Status, e.Notes, e.ReportRef = strField("severity"), strField("status"), strField("notes"), strField("report_ref")
		e.MatchedAt, e.ReportMD = strField("matched_at"), strField("report_md")
		if _, ok := args["evidence"]; ok || mcpHasTraffic(args) {
			ev := clipEvidence(mcpTrafficEvidence(args))
			e.Evidence = &ev
		}
		if v, ok := args["cvss"].(float64); ok {
			e.CVSS = &v
		}
		cp, hasCollab, err := mcpCollabPatch(args)
		if err != nil {
			return mcpErr(err)
		}
		if e != (db.FindingEdit{}) || !hasCollab {
			if err := db.UpdateFindingFields(id, e); err != nil {
				return mcpErr(err)
			}
		}
		if hasCollab {
			if _, err := db.SetFindingCollab(id, cp, "agent"); err != nil {
				return mcpErr(err)
			}
		}
		f, _ := db.GetFinding(id)
		attachCollabs(f)
		return mcpText(mcpJSON(f))

	case "bulk_update_findings":
		ids := mcpIDs(args["ids"])
		st := getStr("status")
		if len(ids) == 0 || len(ids) > 1000 {
			return mcpErr(fmt.Errorf("ids: 1-1000 finding ids"))
		}
		n := 0
		for _, id := range ids {
			if err := db.UpdateFindingFields(id, db.FindingEdit{Status: &st}); err != nil {
				if errors.Is(err, db.ErrFindingNotFound) {
					continue
				}
				return mcpErr(fmt.Errorf("after %d updated: %w", n, err))
			}
			n++
		}
		return mcpText(fmt.Sprintf("%d finding(s) set to %s", n, st))

	// set_finding_label is the one way to move findings: the four labels for
	// normal use, with the raw status/verdict fields as escape hatches for the
	// states the labels deliberately don't expose (drafted, approved, a
	// specific operator verdict). One id or many; the old per-field tools
	// (set_finding_stage / update_finding_status / set_finding_verdict /
	// bulk_update_findings) are still the handlers underneath.
	case "set_finding_label":
		ids := mcpIDs(args["ids"])
		if id := int64(getInt("id", 0)); id != 0 {
			ids = append(ids, id)
		}
		if len(ids) == 0 || len(ids) > 1000 {
			return mcpErr(fmt.Errorf("give id, or ids (1-1000)"))
		}
		label, status, verdict := getStr("label"), getStr("status"), getStr("verdict")
		if label == "" && status == "" && verdict == "" {
			return mcpErr(fmt.Errorf("give label (%s), or a raw status / verdict", strings.Join(db.FindingStages, " | ")))
		}
		done, warns := 0, []string{}
		for _, id := range ids {
			if label != "" {
				if _, w, err := applyFindingStage(id, label); err != nil {
					return mcpErr(err)
				} else if len(w) > 0 {
					warns = append(warns, w...)
				}
			}
			if status != "" {
				if err := db.UpdateFindingStatus(id, status, getStr("report_ref"), getStr("notes")); err != nil {
					return mcpErr(err)
				}
			}
			if verdict != "" {
				f, err := db.GetFinding(id)
				if err != nil || f == nil {
					return mcpErr(fmt.Errorf("finding %d not found", id))
				}
				if !findingVerdicts[verdict] {
					return mcpErr(fmt.Errorf("verdict must be true_positive, likely, needs_manual_review, needs_more_impact, false_positive or empty"))
				}
				if err := db.SetFindingVerdict(f, verdict); err != nil {
					return mcpErr(err)
				}
			}
			done++
		}
		what := label
		if what == "" {
			what = strings.TrimSpace(status + " " + verdict)
		}
		auditActor("mcp", "finding.label", "", fmt.Sprintf("%d → %s", done, what))
		msg := fmt.Sprintf("%d finding(s) set to %s", done, what)
		if len(warns) > 0 {
			msg += " (warnings: " + strings.Join(warns, "; ") + ")"
		}
		return mcpText(msg)

	case "delete_findings":
		ids := mcpIDs(args["ids"])
		if len(ids) > 1000 {
			return mcpErr(fmt.Errorf("ids: at most 1000 finding ids"))
		}
		if len(ids) == 0 {
			// Delete by filter — the same filter list_findings takes, so an
			// agent can clear a whole pile ("stage=not_reportable") without
			// paging the ids out first. db refuses an empty filter.
			fl := db.FindingFilter{Stage: getStr("stage"), Status: getStr("status"), Severity: getStr("severity"),
				Module: getStr("module"), Program: getStr("program"), ScanID: getStr("scan_id"),
				Target: getStr("target"), Q: getStr("q"), ExcludePrivate: role != mcpRoleAdmin}
			n, err := db.DeleteFindingsByFilter(fl)
			if err != nil {
				return mcpErr(err)
			}
			auditActor("mcp", "findings.delete", "", fmt.Sprintf("%d deleted by filter", n))
			return mcpText(fmt.Sprintf("%d finding(s) deleted by filter", n))
		}
		n, err := db.DeleteFindings(ids)
		if err != nil {
			return mcpErr(err)
		}
		auditActor("mcp", "findings.delete", "", fmt.Sprintf("%d deleted", n))
		return mcpText(fmt.Sprintf("%d finding(s) deleted", n))

	case "send_finding_to_discord":
		f, err := db.GetFinding(int64(getInt("id", 0)))
		if err != nil {
			return mcpErr(err)
		}
		at, err := notifyFindingDiscord(context.Background(), f, "mcp")
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("sent finding #%d to Discord at %d", f.ID, at))

	case "update_finding_status":
		if err := db.UpdateFindingStatus(int64(getInt("id", 0)), getStr("status"), getStr("report_ref"), getStr("notes")); err != nil {
			return mcpErr(err)
		}
		return mcpText("updated")

	case "set_finding_stage":
		out, warns, err := applyFindingStage(int64(getInt("id", 0)), getStr("stage"))
		if err != nil {
			return mcpErr(err)
		}
		msg := "stage set"
		if len(warns) > 0 {
			msg += " (" + strings.Join(warns, "; ") + ")"
		}
		return mcpText(msg + ":\n" + mcpJSON(out))

	case "set_finding_reminder":
		id := int64(getInt("id", 0))
		days := getInt("days", -1)
		if id == 0 || days < 0 {
			return mcpErr(fmt.Errorf("id and days required (days=0 clears)"))
		}
		if days > remindMaxDays {
			days = remindMaxDays
		}
		var at int64
		if days > 0 {
			at = time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Unix()
		}
		if err := db.SetFindingReminder(id, at); err != nil {
			return mcpErr(err)
		}
		if at > 0 {
			return mcpText(fmt.Sprintf("reminder set for finding #%d in %d day(s)", id, days))
		}
		return mcpText(fmt.Sprintf("reminder cleared for finding #%d", id))

	case "list_notifications":
		view, err := notificationsFor(role == mcpRoleAdmin)
		if err != nil {
			return mcpErr(err)
		}
		list, unread, err := view.List(getInt("limit", 50))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%d unread:\n%s", unread, mcpJSON(list)))

	case "create_notification":
		title := getStr("title")
		if title == "" {
			return mcpErr(fmt.Errorf("title required"))
		}
		if err := db.CreateNotification(db.Notification{Kind: "agent", Title: title, Body: getStr("body"), Link: getStr("link")}); err != nil {
			return mcpErr(err)
		}
		return mcpText("notification created")

	case "mark_notification_read":
		view, err := notificationsFor(role == mcpRoleAdmin)
		if err != nil {
			return mcpErr(err)
		}
		if all, _ := args["all"].(bool); all {
			if err := view.MarkAllRead(); err != nil {
				return mcpErr(err)
			}
			return mcpText("all notifications marked read")
		}
		id := int64(getInt("id", 0))
		if id == 0 {
			return mcpErr(fmt.Errorf("id or all required"))
		}
		found, err := view.MarkRead(id)
		if err != nil {
			return mcpErr(err)
		}
		if !found {
			return mcpErr(fmt.Errorf("notification %d not found", id))
		}
		return mcpText("marked read")

	case "list_scans":
		return mcpListScans(role, args)

	case "scan_detail":
		rec, err := db.GetScan(getStr("scan_id"))
		if err != nil || rec == nil {
			return mcpErr(fmt.Errorf("scan not found"))
		}
		return mcpText(mcpJSON(mcpScanDetail(rec)))

	case "scan_results":
		return mcpScanResults(args)

	case "clientside_results":
		return mcpClientSideResults(args)

	case "identity_diff":
		return mcpIdentityDiff(role, args)
	case "apk_recon":
		return mcpAPKRecon(args)

	case "scope_check":
		sc := triageScopeFor(getStr("host"))
		return mcpText(mcpJSON(sc))

	case "cve_lookup":
		rec, err := db.GetCVE(strings.ToUpper(getStr("cve")))
		if err != nil {
			return mcpErr(fmt.Errorf("CVE not tracked"))
		}
		// Retroactive PoC-author blocklist: drop now-blocked proofs / un-confirm.
		cveRadarFilterProofs(rec)
		return mcpText(mcpJSON(rec))

	case "port_lookup":
		rows, total, err := db.ListHostPorts(getStr("host"), 0, 100)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%d open port(s) (total %d):\n%s", len(rows), total, mcpJSON(rows)))

	case "discovered_assets":
		hours := getInt("hours", 168)
		limit := getInt("limit", 25)
		rows, err := db.ListRecentlyDiscoveredSubdomains(limit, hours)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%d asset(s):\n%s", len(rows), mcpJSON(rows)))

	case "write_finding_report":
		id := int64(getInt("id", 0))
		f, err := db.GetFinding(id)
		if err != nil {
			return mcpErr(err)
		}
		regenerate, _ := args["regenerate"].(bool)
		if !regenerate && strings.TrimSpace(f.ReportMD) != "" {
			return mcpText(f.ReportMD)
		}
		if !regenerate && f.AI != nil && strings.TrimSpace(f.AI.ReportMD) != "" {
			_ = db.UpdateFindingReport(id, f.AI.ReportMD)
			return mcpText(f.AI.ReportMD)
		}
		evidence := buildEvidencePack(f)
		reply, cerr := brainComplete(reportSpecSystem, evidence)
		if cerr == nil && strings.TrimSpace(reply) != "" {
			_ = db.UpdateFindingReport(id, reply)
			return mcpText(reply)
		}
		sc := reportScaffold(f, evidence)
		_ = db.UpdateFindingReport(id, sc)
		return mcpText(sc)
	case "list_settings", "get_setting", "set_setting":
		return mcpSettingTool(name, getStr("key"), getStr("value"))

	case "reveal_setting":
		return mcpRevealSetting(getStr("key"))
	case "list_accounts":
		return mcpListAccounts(getStr("platform"))
	case "reveal_account":
		return mcpRevealAccount(int64(getInt("id", 0)))
	case "list_credentials":
		return mcpListCredentials(getStr("platform"), getStr("program"))
	case "record_coverage":
		return mcpRecordCoverage(args)
	case "list_coverage":
		return mcpListCoverage(args)
	case "coverage_summary":
		return mcpCoverageSummary(args)
	case "coverage_gaps":
		return mcpCoverageGaps(args)
	case "coverage_todo":
		return mcpCoverageTodo(args)
	case "coverage_map":
		return mcpCoverageMap(role, getStr)
	case "coverage_resolve":
		return mcpCoverageResolve(getStr, getInt)
	case "coverage_skip":
		return mcpCoverageSkip(getStr, getInt)
	case "list_domains":
		return mcpListDomains()
	case "list_subdomains":
		return mcpListSubdomains(getStr, func(k string) (bool, bool) { b, ok := args[k].(bool); return b, ok })
	case "program_decisions":
		return mcpProgramDecisions(getStr)
	case "program_add_decision":
		return mcpProgramAddDecision(getStr)
	case "program_intel":
		return mcpProgramIntel(getStr)
	case "program_set_intel":
		return mcpProgramSetIntel(getStr, args)
	case "list_submissions":
		return mcpListSubmissions(role, getStr)
	case "add_found_secret":
		return mcpAddFoundSecret(args)
	case "list_found_secrets":
		return mcpListFoundSecrets(args)
	case "reveal_found_secret":
		return mcpRevealFoundSecret(int64(getInt("id", 0)))
	case "update_found_secret":
		return mcpUpdateFoundSecret(args)
	case "delete_found_secret":
		return mcpDeleteFoundSecret(int64(getInt("id", 0)))
	case "add_test_account":
		return mcpAddTestAccount(args)
	case "list_test_accounts":
		return mcpListTestAccounts(args)
	case "reveal_test_account":
		return mcpRevealTestAccount(int64(getInt("id", 0)))
	case "delete_test_account":
		return mcpDeleteTestAccount(int64(getInt("id", 0)))
	case "provision_status":
		return mcpProvisionStatus(args)
	case "provision_approve":
		return mcpProvisionApprove(args)
	case "provision_revoke":
		return mcpProvisionRevoke(args)
	case "provision_run":
		return mcpProvisionRun(args)
	case "reveal_credential":
		return mcpRevealCredential(int64(getInt("id", 0)), getStr("platform"), getStr("program"))
	case "program_info":
		platform, handle := mcpProgramRef(getStr("platform"), getStr("handle"), getStr("program"))
		return mcpProgramInfoView(platform, handle, role != mcpRoleAdmin)
	case "sa_refresh_programs":
		return mcpRefreshBBSA()
	case "set_credential":
		return mcpSetCredential(manualCredentialInput{
			Platform: getStr("platform"), ProgramSlug: getStr("program_slug"),
			ProgramTitle: getStr("program_title"), AccountID: int64(getInt("account_id", 0)),
			PoolName: getStr("pool_name"), Login: getStr("login"),
			Secret: getStr("secret"), Note: getStr("note"),
		})

	case "add_program":
		getStrs := func(k string) []string {
			raw, _ := args[k].([]any)
			out := make([]string, 0, len(raw))
			for _, x := range raw {
				if v, ok := x.(string); ok && strings.TrimSpace(v) != "" {
					out = append(out, v)
				}
			}
			return out
		}
		bounty := true // most programs pay; a VDP has to say so
		if b, ok := args["offers_bounty"].(bool); ok {
			bounty = b
		}
		return mcpAddProgram(addProgramInput{
			Handle: getStr("handle"), Platform: getStr("platform"), Company: getStr("company"),
			URL: getStr("url"), Scope: getStrs("scope"), OutOfScope: getStrs("out_of_scope"),
			FindingID: int64(getInt("finding_id", 0)), OffersBounty: bounty,
		})

	case "program_accounts":
		platform, handle := mcpProgramRef(getStr("platform"), getStr("handle"), getStr("program"))
		platform = strings.ToLower(platform)
		if id := int64(getInt("finding_id", 0)); id > 0 && handle == "" {
			p, h, err := findingProgramRef(fmt.Sprint(id))
			if err != nil {
				return mcpErr(err)
			}
			platform, handle = p, h
		}
		if platform == "" || !validProgramHandle(handle) {
			return mcpErr(errProgramRefRequired)
		}
		var probe map[string]string
		if live, _ := args["check"].(bool); live {
			if !canProbeProgramVisibility(platform) {
				return mcpErr(fmt.Errorf("a live check is only available for h1 and ywh"))
			}
			probe = probeProgramVisibility(platform, handle)
			var holders []string
			answered := false
			for label, verdict := range probe {
				switch verdict {
				case "yes":
					answered = true
					holders = append(holders, label)
				case "no":
					answered = true
				}
			}
			if answered {
				if err := bbcatalog.SaveProgramVisibility(platform, handle, holders); err == nil {
					invalidateProgramAccountsCache()
				}
			}
			mcpAudit("program_accounts", platform+"/"+handle, fmt.Sprintf("live check: %d holder(s)", len(holders)))
		}
		return mcpText(mcpJSON(buildProgramAccountsCard(platform, handle, probe)))

	case "bulk_add_findings":
		rows, err := mcpBulkFindingRows(args["findings"])
		if err != nil {
			return mcpErr(err)
		}
		if txt := getStr("text"); strings.TrimSpace(txt) != "" {
			parsed, perr := parseFindingBatch(txt)
			if perr != nil {
				return mcpErr(perr)
			}
			rows = append(rows, parsed...)
		}
		if len(rows) == 0 {
			return mcpErr(fmt.Errorf("nothing to add — pass findings[] or text with at least one '# Title' heading"))
		}
		if len(rows) > maxBulkFindings {
			return mcpErr(fmt.Errorf("%d findings in one batch; the limit is %d", len(rows), maxBulkFindings))
		}
		var defaults bulkFindingIn
		if d, ok := args["defaults"].(map[string]any); ok {
			defaults = mcpBulkFindingRow(d)
		}
		dry, _ := args["dry_run"].(bool)
		dupes, _ := args["allow_duplicates"].(bool)
		res := runBulkAdd(rows, defaults, dry, dupes)
		if !dry && res.Created > 0 {
			mcpAudit("bulk_add_findings", "", fmt.Sprintf("%d created, %d duplicate, %d failed", res.Created, res.Duplicates, res.Errors))
		}
		return mcpText(mcpJSON(res))

	case "list_monitor_targets":
		return mcpMonitorTargets("list", args)
	case "add_monitor_target":
		return mcpMonitorTargets("add", args)
	case "remove_monitor_target":
		return mcpMonitorTargets("remove", args)
	case "pause_monitor_target":
		return mcpMonitorTargets("pause", args)
	case "resume_monitor_target":
		return mcpMonitorTargets("resume", args)
	case "run_monitor_target":
		return mcpMonitorTargets("run", args)
	case "files_monitor_target":
		return mcpMonitorTargets("files", args)
	case "monitor_changes":
		return mcpMonitorTargets("changes", args)

	case "cancel_scan":
		if err := CancelScanByID(getStr("scan_id")); err != nil {
			return mcpErr(err)
		}
		return mcpText("cancel requested")
	case "pause_scan":
		if err := PauseScanByID(getStr("scan_id")); err != nil {
			return mcpErr(err)
		}
		return mcpText("paused")
	case "resume_scan":
		if err := ResumeScanByID(getStr("scan_id")); err != nil {
			return mcpErr(err)
		}
		return mcpText("resumed")
	case "edit_scan":
		id := getStr("scan_id")
		if id == "" || strings.ContainsAny(id, " /\\") {
			return mcpErr(fmt.Errorf("scan_id required"))
		}
		var name, desc *string
		if v, ok := args["name"].(string); ok {
			v = cleanScanText(v, scanNameMax, false)
			name = &v
		}
		if v, ok := args["description"].(string); ok {
			v = cleanScanText(v, scanDescMax, true)
			desc = &v
		}
		if name == nil && desc == nil {
			return mcpErr(fmt.Errorf("give name and/or description"))
		}
		if _, err := applyScanMeta(id, name, desc); err != nil {
			return mcpErr(err)
		}
		return mcpText("scan updated")
	case "import_scan_findings":
		id := getStr("scan_id")
		if rec, err := db.GetScan(id); err != nil || rec == nil {
			return mcpErr(fmt.Errorf("scan not found"))
		}
		withAI := true
		if v, ok := args["ai_review"].(bool); ok {
			withAI = v
		}
		info, _ := args["include_info"].(bool)
		withAI = withAI && brain.Available()
		enqueueTriage(triageJob{ScanID: id, Reason: "mcp import", AI: withAI, IncludeInfo: info}, true)
		return mcpText(fmt.Sprintf("queued import of %s (ai_review=%v include_info=%v)", id, withAI, info))
	case "sync_platform_reports":
		results := syncPlatformReports()
		return mcpText(mcpJSON(results))
	case "submit_finding":
		// Admin-only and gated: submitting externally sends on the operator's
		// behalf. mcpToolAllowed already blocks members, but keep a hard guard
		// here so no in-process path can reach it as a member.
		if role != mcpRoleAdmin {
			return mcpErr(fmt.Errorf("submit_finding is admin-only"))
		}
		return mcpSubmitFinding(args)
	case "money_import_relay":
		return mcpMoneyImportRelay(args["payload"])
	case "money_import_qnb_statement":
		data, err := moneyQNBDecodeBase64(getStr("content_base64"))
		if err != nil {
			return mcpErr(err)
		}
		res, err := moneyQNBImportBytes(data)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(res))
	case "money_statement_status":
		return mcpText(mcpJSON(map[string]any{"qnb": moneyQNBStatus(time.Now().UTC())}))
	case "tasks_list", "tasks_get", "tasks_add", "tasks_update", "tasks_note", "tasks_link_findings", "tasks_check", "tasks_add_step", "tasks_delete":
		return mcpTasksCallRole(role, name, args)
	case "report_templates":
		return mcpReportTemplates(getStr("action"), args)
	case "admin":
		return mcpAdmin(getStr("action"), args)
	case "fix_pr":
		return mcpFixPR(args)
	case "money_overview":
		accts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
		if err != nil {
			return mcpErr(err)
		}
		holdings, err := loadMoneyJSON[MoneyHolding](moneyHoldingsKey)
		if err != nil {
			return mcpErr(err)
		}
		txs, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
		if err != nil {
			return mcpErr(err)
		}
		netWorth, err := loadMoneyJSON[MoneyNetWorth](moneyNetWorthKey)
		if err != nil {
			return mcpErr(err)
		}
		recentTxs := txs
		if len(recentTxs) > 20 {
			recentTxs = recentTxs[len(recentTxs)-20:]
		}
		return mcpText(mcpJSON(map[string]any{
			"accounts": moneyNonNil(accts), "holdings": moneyNonNil(holdings),
			"recent_transactions": moneyNonNil(recentTxs),
			"summary":             moneySummaryFor(accts, netWorth), "net_worth": moneyNonNil(netWorth),
			"fx_rates": moneyFXRates(), "budget": moneyBudgetSnapshot(),
		}))
	case "money_accounts":
		accts, err := loadMoneyJSON[MoneyAccount]("money_accounts")
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(accts))
	case "money_sync":
		source := strings.ToLower(getStr("source"))
		results := map[string]any{}
		syncOne := func(name string, fn func() map[string]any) {
			defer func() {
				if r := recover(); r != nil {
					results[name] = map[string]any{"ok": false, "error": fmt.Sprintf("%v", r)}
				}
			}()
			// The closure owns its result. Never overwrite an error with a generic
			// success after it returns.
			results[name] = fn()
		}
		if source == "all" || source == "" || source == "binance" {
			syncOne("binance", func() map[string]any {
				k := strings.TrimSpace(os.Getenv("BINANCE_API_KEY"))
				s := strings.TrimSpace(os.Getenv("BINANCE_API_SECRET"))
				if k == "" || s == "" {
					return map[string]any{"ok": false, "error": "not configured"}
				}
				total, assets, err := moneyBinanceTotalUSDT(k, s)
				if err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				if _, err := moneyStoreAccount(moneyBinanceAccount(total, assets)); err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				imported, skipped := moneyBinanceImportHistory(k, s)
				return map[string]any{"ok": true, "total_usdt": total, "assets": assets, "imported": imported, "skipped": skipped}
			})
		}
		if source == "all" || source == "" || source == "bybit" {
			syncOne("bybit", func() map[string]any {
				k := strings.TrimSpace(os.Getenv("BYBIT_API_KEY"))
				s := strings.TrimSpace(os.Getenv("BYBIT_API_SECRET"))
				if k == "" || s == "" {
					return map[string]any{"ok": false, "error": "not configured"}
				}
				total, coins, err := moneyBybitTotalUSDT(k, s)
				if err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				if _, err := moneyStoreAccount(moneyBybitAccount(total, coins)); err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				imported, skipped := moneyBybitImportHistory(k, s)
				return map[string]any{"ok": true, "total_usdt": total, "coins": len(coins), "imported": imported, "skipped": skipped}
			})
		}
		if source == "all" || source == "" || source == "h1" {
			syncOne("h1", func() map[string]any {
				username, token := moneyH1Credentials()
				if username == "" || token == "" {
					return map[string]any{"ok": false, "error": "not configured"}
				}
				total, payments, err := moneyH1EarningsTotal(username, token)
				if err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				if _, err := moneyStoreAccount(moneyH1Account(total, payments)); err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				imported, skipped := moneyH1ImportPayments(username, token)
				return map[string]any{"ok": true, "total_usd": total, "payments": payments, "imported": imported, "skipped": skipped}
			})
		}
		if source == "all" || source == "" || source == "ywh" {
			syncOne("ywh", func() map[string]any {
				total, n, err := moneyYWHRewardsTotal()
				if err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				if _, err := moneyStoreAccount(moneyYWHAccount(total, n)); err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				return map[string]any{"ok": true, "total_eur": total, "accounts": n}
			})
		}
		if source == "all" || source == "" || source == "egx" {
			syncOne("egx", func() map[string]any {
				res, err := moneyRefreshEGXPrices(true)
				if err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				return res
			})
		}
		return mcpText(mcpJSON(results))
	case "money_add_transaction":
		entry := getStr("entry")
		if entry == "" {
			return mcpErr(fmt.Errorf("entry is required"))
		}
		txType := getStr("type")
		if txType == "" {
			txType = "income"
		}
		currency := strings.ToUpper(getStr("currency"))
		if currency == "" {
			currency = "EGP"
		}
		amount := getFloat("amount", 0)
		if amount == 0 {
			return mcpErr(fmt.Errorf("amount is required and must be non-zero"))
		}
		date := getStr("date")
		if date == "" {
			date = time.Now().Format("2006-01-02")
		}
		tx := MoneyTransaction{
			Entry: entry, Type: txType, Amount: moneySignedAmount(txType, amount),
			Currency: currency, Status: "completed", Date: date,
			Account: getStr("account"), Platform: getStr("platform"),
		}
		count, err := moneyAppendTransaction(tx)
		if err != nil {
			return mcpErr(err)
		}
		utils.SafeGo("money:budget-check", moneyCheckBudgetAlerts)
		return mcpText(mcpJSON(map[string]any{"ok": true, "transaction": tx, "total_transactions": count}))
	case "money_add_account":
		name := getStr("name")
		if name == "" {
			return mcpErr(fmt.Errorf("name is required"))
		}
		currency := strings.ToUpper(getStr("currency"))
		if currency == "" {
			currency = "EGP"
		}
		acctType := getStr("acct_type")
		if acctType == "" {
			acctType = "cash"
		}
		balance := getFloat("balance", 0)
		created, err := moneyStoreAccount(MoneyAccount{
			Name: name, Currency: currency, Balance: balance, Type: acctType,
			LastSync: time.Now().UTC().Format(time.RFC3339),
		})
		if err != nil {
			return mcpErr(err)
		}
		accts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"ok": true, "created": created, "accounts": len(accts)}))
	case "ai_review_finding":
		f, err := db.GetFinding(int64(getInt("id", 0)))
		if err != nil {
			return mcpErr(err)
		}
		if !brain.Available() {
			return mcpErr(fmt.Errorf("no AI provider key configured"))
		}
		tf, err := findingForReview(f)
		if err != nil {
			return mcpErr(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		if _, err := triageEngine.ReviewOne(ctx, loadTriageConfig(), tf, true); err != nil {
			return mcpErr(err)
		}
		out, _ := db.GetFinding(f.ID)
		return mcpText(mcpJSON(out))
	case "set_finding_verdict":
		f, err := db.GetFinding(int64(getInt("id", 0)))
		if err != nil {
			return mcpErr(err)
		}
		v := getStr("verdict")
		if !findingVerdicts[v] {
			return mcpErr(fmt.Errorf("verdict must be true_positive, likely, needs_manual_review, needs_more_impact, false_positive or empty"))
		}
		if f.FKey == "" {
			if _, err := findingForReview(f); err != nil {
				return mcpErr(err)
			}
		}
		if err := db.SetFindingVerdict(f, v); err != nil {
			return mcpErr(err)
		}
		return mcpText("verdict recorded")

	case "actionable_cves":
		recs, err := db.ActionableCVEs(getInt("limit", 20))
		if err != nil {
			return mcpErr(err)
		}
		if len(recs) == 0 {
			return mcpText("no actionable CVEs right now — everything PoC-confirmed is either templated, swept, or not web-reachable")
		}
		return mcpText(mcpJSON(recs))

	case "corpus_filter":
		hosts, total, err := db.FilterLiveHosts(getStr("pattern"), getInt("limit", 500))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%d host(s) (total %d):\n%s", len(hosts), total, mcpJSON(hosts)))

	case "list_cves":
		f := db.CVEFilter{Q: getStr("q"), RunState: strings.ToLower(getStr("run")), Limit: getInt("limit", 25), Offset: getInt("offset", 0)}
		if v, ok := args["poc"].(bool); ok {
			f.PoCOnly, f.NoPoCOnly = v, !v
		}
		if v, ok := args["min_cvss"].(float64); ok {
			f.MinScore = v
		}
		if f.Limit > 200 {
			f.Limit = 200
		}
		rows, total, err := db.ListCVEs(f)
		if err != nil {
			return mcpErr(err)
		}
		ids := make([]string, 0, len(rows))
		for _, r := range rows {
			ids = append(ids, r.CVEID)
		}
		runs, _ := db.PocdayRunsFor(ids)
		var b strings.Builder
		fmt.Fprintf(&b, "%d CVE(s) (total %d)\n", len(rows), total)
		for _, r := range rows {
			// Retroactive PoC-author blocklist: drop now-blocked proofs / un-confirm.
			cveRadarFilterProofs(r)
			run := runs[r.CVEID]
			line := fmt.Sprintf("%s | CVSS %.1f | %s | poc=%t | run=%s", r.CVEID, r.CVSSScore, firstNonEmptyStr(r.AttackVector, "vector ?"),
				r.PoCPublished, db.CVERunState(r, run))
			if run != nil {
				line += fmt.Sprintf(" (pocday %s, %d hits)", run.Status, run.Hits)
			}
			if r.Label != "" {
				line += " | label " + r.Label
			}
			fmt.Fprintf(&b, "%s | %s\n", line, clipText(r.Description, 140))
		}
		return mcpText(b.String())
	case "mark_cve":
		cve := strings.ToUpper(getStr("cve"))
		mark := strings.ToLower(getStr("mark"))
		if mark == "auto" {
			mark = db.CVEMarkAuto
		}
		if cve == "" || (mark != db.CVEMarkAuto && mark != db.CVEMarkRan && mark != db.CVEMarkNever) {
			return mcpErr(fmt.Errorf("cve and mark (ran | never | auto) are required"))
		}
		if err := db.SetCVERunMark(cve, mark); err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%s run state: %s", cve, firstNonEmptyStr(mark, "auto (from runs)")))
	case "pocday_status":
		return mcpText(mcpJSON(pocdayStatusPayload(getInt("limit", 20))))
	case "pocday_run":
		cve := strings.ToUpper(getStr("cve"))
		if !cveIDRE.MatchString(cve) {
			return mcpErr(fmt.Errorf("cve must look like CVE-2026-12345"))
		}
		if rec, err := db.GetCVE(cve); err != nil || rec == nil {
			return mcpErr(fmt.Errorf("%s is not tracked by the radar", cve))
		}
		if f := cveFlagOf(cve); f != nil {
			return mcpErr(fmt.Errorf("%s is %s", cve, cveFlagNote(f)))
		}
		if !pocdayEnabled() {
			return mcpErr(fmt.Errorf("PoC-day is switched off (POCDAY=off)"))
		}
		if !pocdayEnqueue(cve, "MCP pocday_run", true) {
			return mcpText(cve + " is already queued or running — check pocday_status")
		}
		if cveScanApprovalRequired() {
			return mcpText(cve + " queued at the front of the PoC-day queue. CVE scan approval is on: once a template is found the run stops at awaiting_approval and nothing is scanned until the operator approves it on the CVE Radar page (agents cannot approve) — check pocday_status")
		}
		return mcpText(cve + " queued at the front of the PoC-day queue — check pocday_status for progress")
	case "bulk_scan":
		return mcpBulkScan(role, args)
	case "run_scan":
		private, _ := args["private"].(bool)
		if private && role != mcpRoleAdmin {
			return mcpErr(fmt.Errorf("private scans are admin only"))
		}
		name := cleanScanText(getStr("name"), scanNameMax, false)
		scanID, msg, err := mcpLaunchScan(role, getStr("type"), firstNonEmptyStr(getStr("target"), getStr("root")), getStr("template"), name, args)
		if err != nil {
			return mcpErr(err)
		}
		var namePtr, descPtr *string
		if name != "" {
			namePtr = &name
		}
		if d := cleanScanText(getStr("description"), scanDescMax, true); d != "" {
			descPtr = &d
		}
		if namePtr != nil || descPtr != nil {
			_, _ = applyScanMeta(scanID, namePtr, descPtr)
		}
		if private {
			if err := db.SetScanPrivate(scanID, "mcp-admin", true); err != nil {
				return mcpErr(fmt.Errorf("scan %s launched but NOT marked private: %w", scanID, err))
			}
			msg += " — private: admins only"
		}
		return mcpText(msg + " (scan_id: " + scanID + ")" + mcpLaunchState(scanID))
	}
	// Security Lab reference libraries + keyhack (see mcp_securitylab.go).
	if res, handled := callSecurityLabTool(name, getStr, getInt); handled {
		return res
	}
	// Offensive knowledge pack: ATT&CK + WSTG + CWE (see mcp_knowledgepack.go).
	if res, handled := callKnowledgePackTool(name, getStr, getInt); handled {
		return res
	}
	// Static binary recon (see mcp_binrecon.go).
	if res, handled := callBinaryReconTool(name, getStr, getInt); handled {
		return res
	}
	return mcpErr(fmt.Errorf("unknown tool %q", name))
}

// mcpIDs reads a JSON array of ids.
func mcpIDs(v any) []int64 {
	var out []int64
	raw, _ := v.([]any)
	for _, x := range raw {
		if n, ok := x.(float64); ok && n > 0 {
			out = append(out, int64(n))
		}
	}
	return out
}

func mcpErr(err error) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": "error: " + err.Error()}}, "isError": true}
}

// ─────────────────────────────────────────────────────────────────────────────
// Transport
// ─────────────────────────────────────────────────────────────────────────────

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  map[string]any  `json:"params"`
}

// mcpRoleTools are tools whose output or allowed actions depend on the
// caller's role; mcpHandle passes the role derived from the bearer token.
var mcpRoleTools = map[string]func(role, actor, base string, args map[string]any) map[string]any{}

// mcpHandle is the /mcp endpoint: bearer mcp_token, one JSON-RPC per POST.
func mcpHandle(c *gin.Context) {
	tok := strings.TrimSpace(strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer "))
	role, memberID, ok := mcpAuthenticate(tok)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"jsonrpc": "2.0", "error": gin.H{"code": -32001, "message": "invalid or missing MCP token"}, "id": nil})
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "bad body"})
		return
	}
	var req jsonRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "error": gin.H{"code": -32700, "message": "parse error"}, "id": nil})
		return
	}
	// last-used is informational: one DB write per minute, not per request.
	if role == mcpRoleMember {
		touchMCPMember(memberID)
	} else if now := time.Now().UTC().Unix(); role == mcpRoleAdmin && now-mcpLastUsedWritten.Load() >= 60 {
		mcpLastUsedWritten.Store(now)
		_ = db.SetSetting(mcpLastUsedKey, fmt.Sprintf("%d", now))
	}

	// Notifications (no id) get a bare 202.
	if len(req.ID) == 0 {
		c.Status(http.StatusAccepted)
		return
	}
	resp := gin.H{"jsonrpc": "2.0", "id": req.ID}
	switch req.Method {
	case "initialize":
		resp["result"] = gin.H{
			"protocolVersion": "2025-03-26",
			"capabilities":    gin.H{"tools": gin.H{}},
			"serverInfo":      gin.H{"name": "autoar", "version": "1.0"},
		}
	case "ping":
		resp["result"] = gin.H{}
	case "tools/list":
		resp["result"] = gin.H{"tools": mcpToolsFor(role)}
	case "tools/call":
		name, _ := req.Params["name"].(string)
		args, _ := req.Params["arguments"].(map[string]any)
		if args == nil {
			args = map[string]any{}
		}
		// Checked on the exact name sent, before dispatch: internal action
		// names (reveal_setting, money_overview, ...) are not on the member
		// allowlist, so they are refused as well.
		if role == mcpRoleHunt {
			err := mcpHuntActionRefusal(name, args)
			if !mcpToolAllowed(role, name) {
				err = fmt.Errorf("tool %q is not available in a hunt", name)
			}
			if err != nil {
				auditActor("autoar-hunt", "mcp.hunt.denied", clipRunes(name, 80), "")
				resp["result"] = mcpErr(err)
				break
			}
		}
		if !mcpToolAllowed(role, name) {
			auditActor("mcp-member:"+mcpMemberLabel(memberID), "mcp.member.denied", name, "")
			resp["result"] = mcpErr(fmt.Errorf("tool %q is not available to this MCP token (member access)", name))
			break
		}
		if fn := mcpRoleTools[name]; fn != nil {
			// Role-aware tools get the bearer-derived role (never an argument).
			actor := "mcp-admin"
			if role == mcpRoleMember {
				actor = "mcp-member:" + mcpMemberLabel(memberID)
			} else if role == mcpRoleHunt {
				actor = "autoar-hunt"
			}
			resp["result"] = fn(role, actor, mcpBaseURL(c), args)
			break
		}
		resp["result"] = mcpCallToolRole(role, name, args)
	default:
		resp["error"] = gin.H{"code": -32601, "message": "method not found: " + req.Method}
	}
	c.JSON(http.StatusOK, resp)
}

// apiMCPRotateToken issues a fresh MCP token (admin only; shown once).
func apiMCPRotateToken(c *gin.Context) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	tok := "mcp_" + hex.EncodeToString(raw)
	if err := db.SetSetting(mcpTokenKey, tok); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"token": tok, "note": "store it now — retrievable only by rotating again. Use as 'Authorization: Bearer <token>' on POST /mcp"})
}

// apiMCPStatus reports whether a token exists and when it was last used.
func apiMCPStatus(c *gin.Context) {
	tok, _ := db.GetSetting(mcpTokenKey)
	last := db.GetSettingInt(mcpLastUsedKey, 0)
	c.JSON(http.StatusOK, gin.H{
		"enabled":       tok != "",
		"last_used":     time.Unix(int64(last), 0).UTC().Format(time.RFC3339),
		"endpoint":      "/mcp",
		"tools":         len(mcpTools),
		"member_tokens": len(loadMCPMemberTokens()),
		"member_tools":  len(mcpToolsFor(mcpRoleMember)),
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// Settings tools — broad control with hard auth/credential denials and secret masking.
// ─────────────────────────────────────────────────────────────────────────────

// mcpDeniedSettings can never be read (unmasked) or written over MCP. In
// particular, an agent must not be able to disable dashboard authentication or
// rotate the credentials/signing keys that protect the dashboard and MCP itself.
var mcpDeniedSettings = map[string]bool{
	"local_auth_jwt_secret":    true,
	"autoar_jwt_secret":        true,
	"autoar_api_auth_disabled": true,
	"dashboard_user":           true,
	"dashboard_password":       true,
	mcpTokenKey:                true,
	mcpMemberTokensKey:         true,
	// Human approval of CVE scans is the operator's call, never an agent's.
	"cve_scan_approval": true,
}

// mcpSecretKeyShape reports whether a value looks like a credential (masked
// in listings/reads so secrets never flow through an AI context window).
func mcpSecretKeyShape(key string) bool {
	k := strings.ToUpper(key)
	for _, p := range []string{"TOKEN", "SECRET", "PASSWORD", "API_KEY"} {
		if strings.Contains(k, p) {
			return true
		}
	}
	return strings.HasSuffix(k, "_KEY")
}

func mcpMask(key, v string) string {
	if !mcpSecretKeyShape(key) {
		return v
	}
	if len(v) <= 4 {
		return "••••"
	}
	return v[:4] + "…(" + fmt.Sprint(len(v)) + " chars)"
}

func mcpSettingTool(name, key, value string) map[string]any {
	key = strings.ToUpper(strings.TrimSpace(key))
	switch name {
	case "list_settings":
		all, err := db.GetAllSettings()
		if err != nil {
			return mcpErr(err)
		}
		keys := make([]string, 0, len(all))
		for k := range all {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			fmt.Fprintf(&b, "%s = %s\n", k, mcpMask(k, all[k]))
		}
		return mcpText(b.String())
	case "get_setting":
		if key == "" {
			return mcpErr(fmt.Errorf("key is required"))
		}
		if mcpDeniedSettings[strings.ToLower(key)] {
			return mcpErr(fmt.Errorf("%s is not readable over MCP", key))
		}
		v, err := db.GetSetting(key)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpMask(key, v))
	case "set_setting":
		if key == "" {
			return mcpErr(fmt.Errorf("key is required"))
		}
		if mcpDeniedSettings[strings.ToLower(key)] {
			return mcpErr(fmt.Errorf("%s can never be written over MCP", key))
		}
		if err := db.SetSetting(key, value); err != nil {
			return mcpErr(err)
		}
		// env-backed settings need the live env update too (same contract as
		// the settings page): webhook URLs, provider keys, toggles.
		saveEnvSetting(key, value)
		return mcpText("set " + key)
	}
	return mcpErr(fmt.Errorf("unknown settings tool"))
}

// mcpScanResults reads a scan's hits straight from the raw result JSONL on
// disk (the disk-truth rule: conclusions come from the container files, not
// the parsed-results API). Watch scans keep one JSONL under
// global-subdomains/vulnerabilities/; per-scan dirs hold *.jsonl.
func mcpScanResults(args map[string]any) map[string]any {
	getStr := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	scanID := getStr("scan_id")
	if scanID == "" || strings.ContainsAny(scanID, " /\\") {
		return mcpErr(fmt.Errorf("scan_id required"))
	}
	tpl := strings.ToLower(getStr("template"))
	limit := 20
	if v, ok := args["limit"].(float64); ok && int(v) > 0 {
		limit = int(v)
	}
	if limit > 100 {
		limit = 100
	}
	root := utils.GetResultsDir()
	// A csp-gadget scan stores ranked hosts with evidence, not hit lines.
	if p := filepath.Join(root, scanID, cspgadget.ResultsFile); isRegularFile(p) {
		return mcpCSPGadgetResults(scanID, p, tpl, limit)
	}
	candidates := []string{
		filepath.Join(root, scanID),
		filepath.Join(root, "global-subdomains", "vulnerabilities", "nuclei-"+scanID+".json"),
	}
	var files []string
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			files = append(files, c)
			break
		}
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			entries, _ := os.ReadDir(c)
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
					files = append(files, filepath.Join(c, e.Name()))
				}
			}
			if len(files) > 0 {
				break
			}
		}
	}
	if len(files) == 0 {
		// Every other scan: its stored rows, which a running scan fills as it
		// finds results (nuclei writes each finding the moment it matches).
		return mcpStoredScanResults(scanID, tpl, limit)
	}
	type hit struct {
		Host      string `json:"host"`
		MatchedAt string `json:"matched_at"`
		Template  string `json:"template"`
		Name      string `json:"name,omitempty"`
	}
	var hits []hit
	total := 0
	scanned := 0
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			scanned++
			var r struct {
				Host      string `json:"host"`
				MatchedAt string `json:"matched-at"`
				Template  string `json:"template-id"`
				Info      struct {
					Name string `json:"name"`
				} `json:"info"`
			}
			if json.Unmarshal([]byte(line), &r) != nil {
				continue
			}
			if r.Host == "" && r.MatchedAt == "" {
				continue
			}
			if tpl != "" && !strings.Contains(strings.ToLower(r.Template+" "+r.Info.Name), tpl) {
				continue
			}
			total++
			if len(hits) < limit {
				hits = append(hits, hit{Host: r.Host, MatchedAt: r.MatchedAt, Template: r.Template, Name: r.Info.Name})
			}
		}
		fh.Close() // per file: a deferred close held every file open until return
	}
	return mcpText(mcpJSON(map[string]any{
		"scan_id":    scanID,
		"files":      files,
		"lines_read": scanned,
		"total_hits": total,
		"returned":   hits,
	}))
}
