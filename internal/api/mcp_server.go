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
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/cspgadget"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// ─────────────────────────────────────────────────────────────────────────────
// AutoAR as an MCP server (AI-Agent plan, Phase 4)
//
// Streamable-HTTP transport, stateless subset: every POST /mcp carries one
// JSON-RPC 2.0 message and gets one JSON response. Auth is a dedicated
// bearer token (settings: mcp_token) — rotated from the admin API; it grants
// read + whitelisted launch actions ONLY. There is no shell, and no tool files
// a report on a platform: a person submits every report.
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

// mcpFitArgs gives every argument the type its tool's schema names. Some clients send a
// number, a yes or a list as text, for example while they still hold an older schema.
// What cannot be read is refused: a hunt that ignores its test accounts is worse.
func mcpFitArgs(name string, args map[string]any) error {
	if now := mcpRetiredTools[name]; now != "" {
		name = now
	}
	i := slices.IndexFunc(mcpTools, func(t mcpTool) bool { return t.Name == name })
	if i < 0 {
		return nil
	}
	props, _ := mcpTools[i].InputSchema["properties"].(map[string]any)
	for key, v := range args {
		prop, _ := props[key].(map[string]any)
		want, _ := prop["type"].(string)
		text, isText := v.(string)
		if text = strings.TrimSpace(text); !isText || want == "" || want == "string" {
			continue
		}
		if text == "" {
			delete(args, key)
			continue
		}
		raw := text
		if want == "boolean" {
			raw = strings.ToLower(text)
		}
		var got any
		_ = json.Unmarshal([]byte(raw), &got)
		fits := false
		switch got.(type) {
		case float64:
			fits = want == "integer" || want == "number"
		case bool:
			fits = want == "boolean"
		case []any:
			fits = want == "array"
		case map[string]any:
			fits = want == "object"
		}
		if items, _ := prop["items"].(map[string]any); !fits && want == "array" && items["type"] == "string" {
			got, fits = []any{text}, true // one entry without its list
		}
		if !fits {
			return fmt.Errorf("%s: %s must be of type %s, not the text %q", name, key, want, clipStr(text, 80))
		}
		args[key] = got
	}
	return nil
}

// mcpEvidenceProp is the `evidence` argument of the finding tools. It is
// declared a string because some model providers refuse a tool whose schema
// has an untyped or multi-typed property; the handlers still accept an object
// or array from a client that sends one (see mcpEvidenceArg).
var mcpEvidenceProp = strProp("what was observed that proves it: the exact request, the response excerpt, the differential between two accounts. Plain text or JSON text. Kept on the finding (get_finding returns it; the dashboard shows it until the finding has a report); over 60000 bytes its longest bodies are shortened. No personal data beyond what the PoC needs, and no live secrets of others — those go to found_secrets; the tokens of your own test accounts stay in, a triager needs them. Several requests: JSON {\"exchanges\": [{\"kind\": \"setup|login|before|exploit|readback|control|cleanup\", \"shows\": \"what it proves\", \"request\": \"raw request\", \"response\": \"raw response\"}]} — a report needs the exploit, a control and, for a write, the owner's read-back")

// Captured traffic: the request/response that proves a finding, what
// retest_finding replays. Sent alongside evidence; folded into the same stored
// JSON.
var mcpRequestProp = strProp("the raw HTTP request that proves the finding (request line, headers, body) — kept on the finding with its evidence; retest_finding replays it when there is no curl")
var mcpResponseProp = strProp("the raw HTTP response that proves it (status line, headers, body excerpt) — kept next to the request")
var mcpCurlProp = strProp("a ready-to-run curl that reproduces the finding; retest_finding replays it. Redact live secrets first")

var mcpTools = []mcpTool{
	{Name: "list_findings",
		Description: "List findings (the Findings page: every scan hit from nuclei/zerodays/misconfig/takeover/secrets/..., what hunts found (module hunt), one for every report on the platforms (module platform-report), and manual ones). Every finding carries exactly one of four labels in `stage`: not_reviewed (nobody judged it) | reportable (confirmed, not filed) | reported (filed: submitted/resolved/dup/wontfix) | not_reportable (false positive, rejected, or too low-impact). Filter by it with `stage`, set it with set_finding_label. Finer detail lives on its own axis: the raw workflow status (discovered/validated/drafted/approved/submitted/resolved/dup/rejected/wontfix, and fixed: a retest no longer reproduces it). `collab` on a finding is where its report stands on the platform, who sent it and who shares it. `ai` on a finding is a stored judgement: the hunt's that found it, a person's (human_verdict), or an old AI review's. The rows leave out report_md and evidence: get_finding has them.",
		InputSchema: obj(map[string]any{
			"stage":    strProp("label: not_reviewed | reportable | reported | not_reportable (the four partition the list)"),
			"status":   strProp("filter by raw workflow status"),
			"ai":       strProp("stored judgement (`ai`): reportable | true_positive | likely | needs_manual_review | false_positive | unreviewed | error"),
			"module":   strProp("source module: hunt, platform-report, nuclei, zerodays, misconfig, dns-takeover, exposure, ..."),
			"finder":   strProp("who found it: hunts | hunt:<id> (one hunt) | scans | reports (from the platforms) | manual | reporter:<username> (who sent the report)"),
			"scan_id":  strProp("only findings from this scan"),
			"target":   strProp("host filter: one host or domain and everything under it — \"example.com\" also returns findings on api.example.com. A URL, *.example.com or host:port is reduced to the hostname"),
			"host":     strProp("alias of target"),
			"q":        strProp("free text matched against every field of the finding — title, host, program, platform, status, module, template, CVE, matched URL, notes, scan id, who sent the report and the people it is shared with, the stored judgement and the report (raw scanner evidence is excluded — short queries match its random tokens by accident). Several words all have to appear, but each may be in a different field"),
			"severity": strProp("critical | high | medium | low | info"),
			"platform": strProp("h1 | bc | ywh | it | bizone | sa | other"),
			"program":  strProp("program handle (e.g. alibaba, or \"h1 alibaba\"), case-insensitive; __none__ = findings with no program. Each row's program / platform / program_match (in, out, paused, related, guess) says which program the host belongs to"),
			"report":   strProp("1 = only findings with a report link, 0 = only findings without one"),
			"hide_closed": map[string]any{"type": "boolean",
				"description": "leave out rejected / dup / wontfix / fixed findings; ignored when status is set"},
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
		Description: "Load one finding by id, with its evidence, its report and the report's readiness check.",
		InputSchema: obj(map[string]any{"id": intProp("finding id")}, "id")},
	{Name: "retest_finding",
		Description: "Re-run a finding's stored PoC: replay its captured request / curl (falling back to the matched URL as a GET), compare the new response against the stored evidence signal (the extracted match tokens, else the stored status code), and record a timestamped verdict — still_reproducible | fixed | cannot_confirm — with a reproduction count (attempts N, reproduced M). The original evidence is never overwritten; each retest is appended to the finding's retest history, and reproduction_count accrues the reproduced count. A finding that no longer reproduces from an active state is auto-moved to the fixed state. Use after a program says it patched, or before re-submitting a stale finding. Replays go through the SSRF-guarded client; attempts are capped.",
		InputSchema: obj(map[string]any{
			"id":           intProp("finding id"),
			"max_attempts": intProp("how many times to replay the PoC (default 3, max 10)"),
		}, "id")},
	{Name: "import_scan_findings",
		Description: "Pull a scan's vulnerability hits into Findings now (queued). A finished scan is imported on its own; use this for one that is still running or that was missed. include_info also imports info-level nuclei detections.",
		InputSchema: obj(map[string]any{
			"scan_id":      strProp("scan id"),
			"include_info": map[string]any{"type": "boolean", "description": "also import info-level detections"},
		}, "scan_id")},
	{Name: "create_finding",
		Description: "Add a finding (a candidate bug). Bookkeeping only, nothing is submitted. Look with list_findings first, so that one bug is one finding. Give the proof in the same call: evidence, or request/response/curl; high and critical are refused without it. It starts as discovered; write_finding_report makes it reportable. For several at once: bulk_add_findings.",
		InputSchema: obj(map[string]any{
			"title": strProp("short title"), "platform": strProp("h1/bc/ywh/it/bizone/sa/other"),
			"severity": strProp("critical/high/medium/low/info"), "host": strProp("affected host"),
			"program": strProp("program handle"), "cve": strProp("CVE id if any"),
			"status": strProp("leave it out (discovered). submitted/resolved/dup/rejected/wontfix only for one already reported or closed; validated/drafted/approved are refused"), "cvss": cvssProp,
			"matched_at": strProp("exact URL/endpoint"), "notes": strProp("free notes"),
			"report_md": strProp("report draft (markdown)"), "report_ref": strProp("platform report id/URL"),
			"evidence": mcpEvidenceProp, "request": mcpRequestProp, "response": mcpResponseProp, "curl": mcpCurlProp,
		}, "title")},
	{Name: "update_finding",
		Description: "Edit any field of a finding (only the fields you pass change; \"\" clears a text field): title, host, cve, program, platform, severity, cvss, status, notes, report_ref, matched_at, report_md, evidence (replaces the stored evidence), and the captured traffic request/response/curl (folded into the stored evidence). After it is reported: platform_status, bounty, currency, and collaborators (who shares it and their % of the bounty; the list replaces the old one, your share is what is left).",
		InputSchema: obj(map[string]any{
			"id": intProp("finding id"), "title": strProp("title"), "host": strProp("host"), "cve": strProp("CVE id"),
			"program": strProp("program handle"), "platform": strProp("h1/bc/ywh/it/bizone/sa/other"),
			"severity": strProp("critical/high/medium/low/info"), "cvss": cvssProp,
			"status": strProp("discovered/validated/drafted/approved/submitted/resolved/dup/rejected/wontfix/fixed"),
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
		Description: "Permanently delete findings. Pass `ids` for an explicit set, OR the list filters to delete everything they match — e.g. {\"stage\":\"not_reportable\"} clears the not-reportable pile, {\"scan_id\":\"...\"} drops one scan's hits. At least one filter is required; there is no delete-everything. A later scan that sees the same hit recreates it; manual findings are gone for good.",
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
		Description: "Post a finding, with its report when it has one, to the Discord findings channel.",
		InputSchema: obj(map[string]any{"id": intProp("finding id")}, "id")},
	{Name: "set_finding_reminder",
		Description: "Set or clear a revisit reminder on a finding (e.g. a CVE a program only accepts 30-90 days after publication). days>0 schedules it that many days out (capped at 365); days=0 clears it. When due, it posts to the findings Discord and the dashboard notification bell, then clears. A reminder is its own axis — it does not change the finding's label; a finding shows it as remind_at.",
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
		Description: "One scan row by scan_id (status, command, timestamps). A queued scan carries `queue` (its position and the slot count). log=true adds the scan's own log, which says why it failed. Nuclei scans also carry the template(s) they ran: id, name, severity and the YAML source.",
		InputSchema: obj(map[string]any{"scan_id": strProp("scan id"), "log": boolProp("also its last 200 log lines")}, "scan_id")},
	{Name: "scan_results",
		Description: "A scan's results, including a running scan's results so far (nuclei findings are stored the moment they match). Global sweeps read their on-disk JSONL hits; other scans return their stored result rows with severity, module and source file, plus the scan status. Optional template substring filter (template id/name, or finding text); returns capped rows + total count. For a csp_gadget scan: hosts ranked top/high/medium/low with the CSP line, matched script URLs, gadget probe responses and a hunt_hint (template filters on tier, host or signal) — candidates, not findings.",
		InputSchema: obj(map[string]any{
			"scan_id":  strProp("scan id"),
			"template": strProp("optional substring filter on template id/name"),
			"limit":    intProp("max rows to return (default 20, max 100; there is no paging: narrow with template)"),
		}, "scan_id")},
	{Name: "scope_check",
		Description: "Is a host in scope, and for which program? (in/out/paused/unknown).",
		InputSchema: obj(map[string]any{"host": strProp("hostname or URL")}, "host")},
	{Name: "write_finding_report",
		Description: "The report of a finding, ready to paste into the platform, with its readiness check. Written on the first call: impact-first title, CVSS 4.0 and 3.1, the test accounts, numbered steps and the captured requests and responses in full, then checked with the triage skill, corrected and checked again. A title that names no impact, or a severity or score that the captured requests do not show, is corrected on the finding too, and the answer says what it was before. A finding can only be called reportable when the check says READY TO SUBMIT. The check also looks for reports with the same root cause. Takes a few minutes: when it is still at work, call it again with the same id. Nothing is ever submitted.",
		InputSchema: obj(map[string]any{
			"id":     intProp("finding id"),
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "instead of id: queue many reports (max 200) and return at once"},
			"action": map[string]any{"type": "string", "enum": []string{"write", "check", "rewrite"}, "description": "write = write it anew from the evidence; a text that a person or an agent saved is only checked. rewrite = replace such a text too. check = only check the text there is, after you changed it. Left out: the stored report, written now if there is none"},
			"requests": map[string]any{"type": "array", "description": "further captured requests of a hunt that belong in the report, by the traffic id shown under Hunt, Traffic. Not an id from captured_traffic: put those into the finding with captured_traffic action=attach",
				"items": map[string]any{"type": "object", "properties": map[string]any{"id": strProp("traffic id"), "shows": strProp("what it proves, one sentence"),
					"kind": map[string]any{"type": "string", "enum": writeup.Kinds()}}, "required": []string{"id"}}},
		})},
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
			"target":      strProp("domain, host, URL, bucket, owner/repo or org — whatever the type takes (ports and csp_gadget: blank only with corpus=true)"),
			"root":        strProp("alias of target (older clients)"),
			"template":    strProp("nuclei template path/ID or raw YAML (type=nuclei). It is compiled first: one that nuclei cannot load is refused at once with nuclei's reason, and no scan starts"),
			"hosts":       strProp("type=nuclei: comma-separated product words (e.g. 'gitlab' or 'zoneminder,zm') — runs only on live hosts whose tech/title/server fingerprint matches, in minutes, outside the full-sweep queue. Prefer this over a full sweep."),
			"max_hosts":   intProp("type=nuclei with hosts: cap on matched hosts (default 2000, max 5000)"),
			"private":     map[string]any{"type": "boolean", "description": "admin token only: make the scan private — it and its findings are hidden from members"},
			"targeted":    map[string]any{"type": "boolean", "description": "type=nuclei: auto-target by the template's own technology tags — run only on live hosts whose fingerprint matches (minutes, outside the full-sweep queue). Use when you don't want to name the product yourself."},
			"queue":       map[string]any{"type": "boolean", "description": "type=nuclei without hosts: wait behind a running full-corpus sweep instead of failing"},
			"corpus":      map[string]any{"type": "boolean", "description": "type=ports or csp_gadget with a blank target: confirm a scan of EVERY live host of EVERY program in the database (it has no scope filter). Omit it and give a root domain in target to stay in one program's scope"},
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
		Description: "PoC-day pipeline state: recent runs (CVE → template source → scan on all live targets → hits, with PoC→result timing), queue, runs that wait for the operator's approval, host-fingerprint coverage and PoC firehose stats.",
		InputSchema: obj(map[string]any{"limit": intProp("max runs (default 20)")})},
	{Name: "pocday_run",
		Description: "Race one radar-tracked CVE now: take the template saved on it (cves action=set_template), else find an official or community one (PDCP, GitHub nuclei-templates PRs — AutoAR writes no templates itself), run it on all live targets (one full sweep, no fingerprint filter; it waits for the scan slot). With CVE scan approval on (the default) the run stops at awaiting_approval before anything is sent, until the operator approves the exact template, or an edited one, on the CVE Radar page — agents cannot approve. Results land in Findings; nothing is submitted.",
		InputSchema: obj(map[string]any{"cve": strProp("CVE id, e.g. CVE-2026-12345")}, "cve")},
	{Name: "bulk_add_findings",
		Description: "Add many findings at once, each complete with its program, its links and its full report — the batch version of create_finding. Give findings[] (one object per finding) and/or text: a markdown document holding several write-ups, split on its shallowest heading level, where each block's whole markdown becomes that finding's report and \"Host:\" / \"Program:\" / \"Severity:\" / \"Report:\" / \"PoC:\" lines under the heading fill the fields. defaults fills anything a row left empty (one program for the whole batch), and a row that still names no program gets the one its host resolves to. A row whose title+host already exists is reported as a duplicate and NOT written, unless allow_duplicates is set. high and critical need their proof in the row (evidence); one row with a status that a new finding may not have (validated/drafted/approved) refuses the whole batch. Use dry_run:true first to see exactly what would be created.",
		InputSchema: obj(map[string]any{
			"findings": map[string]any{"type": "array", "description": "findings to add (max 200). Fields per row: title (required), host, program, platform, severity, cvss, cve, status, matched_at, notes, evidence, report_ref, poc_ref, report_md",
				"items": obj(map[string]any{
					"title": strProp("short title"), "host": strProp("affected host"),
					"program": strProp("program handle, or the label form \"ywh acme\""), "platform": strProp("h1/bc/ywh/it/bizone/sa/other"),
					"severity": strProp("critical/high/medium/low/info"), "cvss": cvssProp,
					"cve": strProp("CVE id"), "status": strProp("leave it out (discovered); submitted/resolved/dup/rejected/wontfix only for one already reported or closed"),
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
		Description: "Move one or many findings. Normal use is `label` — the four the dashboard shows: not_reviewed | reportable | reported | not_reportable. For the states the labels don't expose, set the raw `status` (discovered/validated/drafted/approved/submitted/resolved/dup/rejected/wontfix/fixed) and/or the `verdict` (true_positive|likely|needs_manual_review|needs_more_impact|false_positive) directly. reportable (also validated/drafted/approved, true_positive and likely) is refused until write_finding_report says the report is ready. The reminder is a separate axis (set_finding_reminder).",
		InputSchema: obj(map[string]any{
			"id":         intProp("one finding id"),
			"ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "many finding ids (max 1000)"},
			"label":      strProp("not_reviewed | reportable | reported | not_reportable"),
			"status":     strProp("raw workflow status (escape hatch for drafted/approved/resolved/...)"),
			"verdict":    strProp("your judgement (escape hatch): true_positive|likely|needs_manual_review|needs_more_impact|false_positive; label=not_reviewed clears it"),
			"report_ref": strProp("platform report id/URL, when status records a submission"),
			"notes":      strProp("free note"),
		})},
	{Name: "submissions",
		Description: "Your reports on the platforms. action=list: the tracked submissions (optional platform, status filters; members do not see bounty amounts). action=sync: read the reports of all accounts now (it also happens every 15 minutes); one that no finding has a link to gets a finding of its own.",
		InputSchema: obj(map[string]any{
			"action":   strProp("list | sync"),
			"platform": strProp("h1 | bc | ywh filter (action=list)"),
			"status":   strProp("status filter (action=list)"),
		}, "action")},
	{Name: "money",
		Description: "Money Management — portfolio overview, sync balances, manage accounts and transactions. action=overview (all accounts, holdings, net worth and what it is made of, FX rates, and how each account gets its figures: sync[].mode auto or manual, last_sync, late, failing_since and why) | sync (refresh now; Binance, Bybit, HackerOne and YesWeHack sync by themselves once a day, so this is only for figures that cannot wait: source=binance|bybit|h1|ywh|egx|all; egx reprices the Thndr EGX holdings from 15-min delayed quotes) | accounts (list money accounts) | add_transaction (record income/expense: entry, type, amount, currency, date, optional account/platform) | add_account (upsert a manual account by name: name, currency, balance, type) | import_relay (import a normalized Binance/Bybit account and Deposit/Withdrawal history fetched locally; payload={source,account,transactions}) | import_qnb_statement (import a QNB Bebasata account statement: content_base64 = the .xls file base64-encoded; duplicates are skipped) | statement_status (QNB statement freshness: last import, days since, whether the monthly import is due).",
		InputSchema: obj(map[string]any{
			"action":         strProp("overview | sync | accounts | add_transaction | add_account | import_relay | import_qnb_statement | statement_status"),
			"source":         strProp("sync source: binance | bybit | h1 | ywh | egx | all (action=sync)"),
			"payload":        map[string]any{"type": "object", "description": "local relay payload: source=binance|bybit, canonical USDT crypto account, and normalized transactions with stable external_id values (action=import_relay)"},
			"content_base64": strProp("the QNB Bebasata account statement (.xls) base64-encoded, at most about 700 KB (action=import_qnb_statement)"),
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
	scheduleTool(),
	{Name: "scan_control",
		Description: "Control one scan by scan_id. action=cancel | pause (a nuclei sweep over all hosts: it stops when the batch it is running is done, keeps its place, frees its scan slot and stays paused over restarts; scans with can_pause=true) | resume (a paused scan goes on where it stopped; before the pause has begun, it takes the pause back) | rescan (run a finished or failed domain_run, subdomain_run, mcp_discovery, dns_cf1016, firebase or whole-corpus nuclei scan again with the same options, as a new scan; start every other type again with run_scan) | resume_run (go on with a failed, timed-out or cancelled domain_run or subdomain_run after its last finished phase) | edit. edit sets the dashboard title/description (name, description; omit to keep, empty string clears).",
		InputSchema: obj(map[string]any{
			"action":      strProp("cancel | pause | resume | rescan | resume_run | edit"),
			"scan_id":     strProp("scan id"),
			"name":        strProp("new title (action=edit)"),
			"description": strProp("new description (action=edit)"),
		}, "action", "scan_id")},
	{Name: "settings",
		Description: "Dashboard settings and stored secrets. action=list (all keys, secret-shaped values masked) | get (one, masked) | set (write; the auth JWT secret and the MCP token can never be set; AUTOAR_MAX_CONCURRENT_SCANS=1..50 changes how many scans run at once, live; DISCORD_CHANNEL_DEFAULT and DISCORD_CHANNEL_<CATEGORY> hold the channel ids of the Discord bot, e.g. FINDINGS, SCANS, MONEY; WEBHOOK_<CATEGORY>_MUTED=true silences one; HUNT_SIGNUP_ALIASES holds the researcher addresses hunts sign up with, one each @wearehackerone.com, @bugcrowdninja.com, @intigriti.me) | reveal (one UNMASKED value for use in a request — allowlisted to persisted keys, audited).",
		InputSchema: obj(map[string]any{
			"action": strProp("list | get | set | reveal"),
			"key":    strProp("setting key, e.g. GITHUB_TOKEN, CVE_RADAR"),
			"value":  strProp("new value for action=set (empty clears)"),
		}, "action")},
	{Name: "accounts",
		Description: "Stored bug-bounty platform accounts (HackerOne, Bugcrowd, YesWeHack, Intigriti, BI.ZONE, bugbounty.sa, Cantina). action=list (no secrets: id, platform, label, username, email, enabled; optional platform filter) | reveal (full UNMASKED credentials for one account id — username, email, token, password, totp_secret; audited).",
		InputSchema: obj(map[string]any{
			"action":   strProp("list | reveal"),
			"platform": strProp("optional platform filter (action=list): h1 | bc | ywh | it | bizone | sa | cantina"),
			"id":       intProp("account id (action=reveal)"),
		}, "action")},
	{Name: "credentials",
		Description: "Program test credentials in the Credentials Manager. action=list (claimed rows, REDACTED; filter by platform/program) | set (store a credential you were GIVEN — platform, program_slug, program_title, login, secret, optional account_id/pool_name/note; audited, value never echoed) | reveal (full UNMASKED login+secret for one row id OR program slug; audited). Does NOT add the program to the catalog — use programs action=add for that.",
		InputSchema: obj(map[string]any{
			"action":        strProp("list | set | reveal"),
			"platform":      strProp("h1 | bc | ywh | it | bizone | sa: filter of list and reveal; the credential's platform for set"),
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
			"action":             strProp("list | add | remove | pause | resume | run | files (both kind=js only) | changes"),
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
			"limit":              intProp("max rows (action=changes; default 50)"),
		}, "action")},
	{Name: "programs",
		Description: "Bug-bounty programs in the catalog. action=info (one program: its scope with what is out of it, corpus subdomains, recent findings, HoF intel, your test creds redacted, and the policy text — platform h1|bc|ywh|it|sa + handle) | policy (the policy text alone; a very long one comes in parts, read on with offset) | add (add a program by hand so findings on its hosts resolve — handle, platform, scope/out_of_scope are LITERAL, optional finding_id/company/url/offers_bounty) | accounts (which of your accounts can submit to a program — platform+handle or finding_id; check=true probes live on h1/ywh) | refresh_sa (re-import bugbounty.sa programs from Notion) | decisions (which programs we hunt or skip and why; optional platform+handle filter) | add_decision (record one: platform, handle, decision, reason; optional reason_code/evidence/program_name) | intel (labels and note kept on a program; platform+handle for one, else all) | set_intel (platform, handle, and labels[] and/or note: what you leave out stays; both empty deletes it).",
		InputSchema: obj(map[string]any{
			"action":        strProp("info | policy | add | accounts | refresh_sa | decisions | add_decision | intel | set_intel"),
			"offset":        intProp("where to read on in a long policy (action=policy)"),
			"platform":      strProp("h1 | bc | ywh | it | sa"),
			"handle":        strProp("program handle/slug"),
			"program":       strProp("instead of platform+handle: \"h1 <handle>\", the label findings show"),
			"finding_id":    intProp("take platform+program (or an in-scope host) from this finding"),
			"company":       strProp("company name (action=add)"),
			"url":           strProp("program page URL (action=add)"),
			"scope":         strArrProp("in-scope entries (action=add; literal hosts / *.wildcards / URLs)"),
			"out_of_scope":  strArrProp("excluded entries (action=add)"),
			"offers_bounty": boolProp("paid program, default true (action=add)"),
			"check":         boolProp("probe each account live and persist (action=accounts; h1/ywh only)"),
			"decision":      strProp("chosen (we hunt it) | refused (its scope or policy) | killed (dropped) | hold (later) (action=add_decision)"),
			"reason":        strProp("one honest sentence (action=add_decision)"),
			"reason_code":   strProp("machine class, e.g. vdp_no_bounty (action=add_decision)"),
			"evidence":      strProp("finding ids / report refs / URLs (action=add_decision)"),
			"program_name":  strProp("display name (action=add_decision/set_intel)"),
			"labels":        strArrProp("intel labels (action=set_intel)"),
			"note":          strProp("intel note (action=set_intel)"),
		}, "action")},
	{Name: "cves",
		Description: "The CVE radar. action=lookup (one tracked CVE with everything about it: CVSS, vector, CWE, PoC links, whether it ran, its verdict, its template with the full YAML, its last PoC-day run — cve) | list (tracked CVEs newest-first; filters q, poc, run=never|active|waiting|tried|ran, verdict, min_cvss, limit, offset) | actionable (PoC-confirmed web-reachable CVEs with no template and no sweep yet — the PoC-runner worklist; limit) | mark (set a CVE's run state by hand — cve, mark=ran after you tested it yourself, never to put it back on the worklist, auto to go back to what the runs say) | verdict (say whether the CVE is real — cve, verdict=validated after you saw it work, false_positive to take it off the list and out of scans and alerts until the verdict changes, none to clear it; reason) | set_template (save a nuclei template on the CVE — cve, template=full YAML; it is checked with nuclei, replaces the one saved before, is used by the CVE's runs, and never starts a scan: pocday_run asks for one, and the operator reads and approves the template on the CVE Radar page) | remove (take CVEs off the radar for good: never tracked, alerted or scanned again — cves, reason; only when the operator asks, and never delete rows in the database instead) | restore (bring removed CVEs back — cves). AutoAR reads every PoC: poc_kind is exploit, detect, version-only (only compares versions) or writeup; fakes, empty repos and adverts do not count as a PoC.",
		InputSchema: obj(map[string]any{
			"action":   strProp("lookup | list | actionable | mark | verdict | set_template | remove | restore"),
			"cve":      strProp("CVE id (action=lookup | mark | verdict | set_template)"),
			"cves":     strArrProp("CVE ids, up to 500 (action=remove | restore)"),
			"reason":   strProp("why (action=remove | verdict, optional)"),
			"verdict":  map[string]any{"type": "string", "enum": []string{"validated", "false_positive", "removed", "none"}, "description": "action=verdict: validated, false_positive or none. action=list: only CVEs with this verdict; false positives and removed CVEs are left out unless asked for"},
			"template": strProp("the whole nuclei template as YAML text (action=set_template)"),
			"mark":     map[string]any{"type": "string", "enum": []string{"ran", "never", "auto"}, "description": "run state to set by hand (action=mark)"},
			"q":        strProp("substring of CVE id/description (action=list)"),
			"poc":      boolProp("true = public PoC only, false = none (action=list)"),
			"run":      map[string]any{"type": "string", "enum": []string{"never", "active", "waiting", "tried", "ran"}, "description": "run-history filter (action=list); waiting: a template was found and the operator has to approve it"},
			"min_cvss": map[string]any{"type": "number", "description": "minimum CVSS (action=list)"},
			"limit":    intProp("max rows"),
			"offset":   intProp("rows to skip (action=list)"),
		}, "action")},
	{Name: "corpus",
		Description: "The recon corpus. action=search (the lists of the Assets page, over everything the scans and hunts found: subdomains, ips, endpoints of a host, js files, open ports, apps, root domains, programs — tab, q, limit; total says how many match) | assets (newest discovered assets in the last N hours — hours default 168, limit) | ports (open ports known for a host — host substring) | filter (live hosts matching a tech/URL substring, the PoC-runner target selector — pattern like joomla/splunk//com_os_cck/, limit; returns urls + fingerprints) | domains (root domains with subdomain/live counts) | subdomains (all known subdomains of a domain; live=true returns live hosts with status).",
		InputSchema: obj(map[string]any{
			"action":  strProp("search | assets | ports | filter | domains | subdomains"),
			"tab":     map[string]any{"type": "string", "enum": db.AssetTabs, "description": "the list to search (action=search)"},
			"q":       strProp("what to look for (action=search), like: root_domain==example.com AND status>=200 AND status<300. = holds, == is, != does not hold, > >= < <= for status and port; AND, OR, brackets; a bare word looks everywhere. Fields: domain (the host or its root domain), root_domain, ip, url, title, tech, status, port, service, cname, record_type, method, path, param, app, bundle_id, platform, program, source, live"),
			"hours":   intProp("lookback window (action=assets; default 168)"),
			"limit":   intProp("max rows: search 50, at most 200; assets 25, at most 500; ports 100, at most 1000; filter 500, at most 5000. domains and subdomains give all"),
			"host":    strProp("hostname substring (action=ports)"),
			"pattern": strProp("tech/URL substring (action=filter)"),
			"domain":  strProp("root domain (action=subdomains)"),
			"live":    boolProp("only live hosts, with status (action=subdomains)"),
		}, "action")},
	{Name: "apk_recon",
		Description: "Static APK recon for an operator-supplied Android app — the same static analysis the dashboard's APK auditor does, shaped for the agent instead of the browser. Give ONE of path (an absolute .apk/.xapk/.apkm on the AutoAR host) or base64 (the APK bytes inline). Unzips and parses the binary AndroidManifest, dex string pools and text resources and returns: package/version/min+targetSdk, debuggable/allowBackup, permissions + the dangerous subset, components (activities/services/receivers/providers) with exported inference (explicit android:exported, or implicit when an intent-filter is present) and their permissions, deep-link handlers (scheme/host/path per exported component — the injectable entry points), embedded endpoints (every http(s) URL), and embedded secrets (AWS/Google/Stripe/GitHub/SendGrid/Mailgun/Slack/JWT/private-key/hardcoded password|token) REDACTED to a prefix + length. Static only — no device automation and no live ADB (a follow-up); nothing in the APK is executed and the APK is treated as untrusted data. To verify a redacted secret, read its raw value from the named file. Use it to map a mobile target's attack surface: exported components, deep links and leaked keys the web app never exposes.",
		InputSchema: obj(map[string]any{
			"path":   strProp("absolute path to a .apk / .xapk / .apkm / .apks on the host running AutoAR"),
			"base64": strProp("the APK bytes inline, base64-encoded (a data: URL prefix and whitespace are tolerated) — only for a file up to about 700 KB, because one call may have 1 MB. A larger APK has to be on the AutoAR host: use path"),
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
		Description: "Test accounts YOU hold on one target host — the attacker / victim / admin logins you registered (or were handed) to test IDOR, account takeover or privilege escalation. Save each one as soon as it exists, and list before you register: if the host already has accounts, sign in with them instead of making new ones. Not the logins a platform issues per program (those are `credentials`) and not keys the target leaked (`found_secrets`). action=add (host, login, secret, role, login_url, note; the program is resolved from the host; the same login on the same host updates that row — a new password replaces the old; audited, password never echoed) | list (passwords hidden; filters target = a domain and everything under it, program, role) | reveal (one id: login + password, and as former_secrets the passwords that hunts replaced; audited) | delete (one id; audited).",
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

// findingVerdicts are the judgements set_finding_label takes besides the labels.
var findingVerdicts = []string{"true_positive", "likely", "needs_manual_review", "needs_more_impact", "false_positive"}

// mcpConfirms tells whether one of the words an agent gives a finding, a status, verdict,
// label or bug status, calls it a confirmed bug that can be reported: the ones that
// findingBugStatusExpr and findingStageExpr (internal/db) read so. An agent may say that
// only of a finding whose report is ready (mcpNotReady). submitted, resolved, dup, wontfix
// and the label reported are not among them: they note down what happened on the platform.
func mcpConfirms(words ...string) bool {
	return slices.ContainsFunc(words, func(w string) bool {
		w = strings.ToLower(strings.TrimSpace(w))
		return slices.Contains(reportableStatus, w) || slices.Contains([]string{"confirmed", "reportable", "true_positive", "likely"}, w)
	})
}

// mcpNewNotReady refuses such a word for a finding that is only being added.
func mcpNewNotReady(status string) error {
	return fmt.Errorf("create it with the status discovered, then call write_finding_report: a finding is %s when its report is ready to submit", strings.TrimSpace(status))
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
		"rescan": "rescan_scan", "resume_run": "resume_scan_run",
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
		"info": "program_info", "policy": "program_policy", "add": "add_program", "accounts": "program_accounts", "refresh_sa": "sa_refresh_programs",
		"decisions": "program_decisions", "add_decision": "program_add_decision", "intel": "program_intel", "set_intel": "program_set_intel",
	},
	"cves": {
		"lookup": "cve_lookup", "list": "list_cves", "actionable": "actionable_cves", "mark": "mark_cve",
		"verdict": "set_cve_verdict", "set_template": "set_cve_template",
		"remove": "remove_cves", "restore": "restore_cves",
	},
	"corpus": {
		"search": "search_assets", "assets": "discovered_assets", "ports": "port_lookup", "filter": "corpus_filter",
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
	"security_lab": {
		"ssrf": "ssrf_payloads", "xss": "xss_payloads", "dorks": "recon_dorks",
		"takeover": "takeover_fingerprints", "keyhack": "keyhack_search",
	},
	"submissions": {
		"list": "list_submissions", "sync": "sync_platform_reports",
	},
	"money": {
		"overview": "money_overview", "sync": "money_sync", "accounts": "money_accounts",
		"add_transaction": "money_add_transaction", "add_account": "money_add_account",
		"import_relay": "money_import_relay", "import_qnb_statement": "money_import_qnb_statement",
		"statement_status": "money_statement_status",
	},
	"tasks":       mcpTaskActions,
	"engagements": mcpTaskActions, // its name from 7.7 to 7.9 (mcpRetiredTools)
}

var mcpTaskActions = map[string]string{
	"list": "tasks_list", "get": "tasks_get", "add": "tasks_add", "update": "tasks_update", "delete": "tasks_delete",
	"note": "tasks_note", "add_step": "tasks_add_step", "check": "tasks_check", "link": "tasks_link_findings",
	"observe": "engagement_observe", "fact": "engagement_fact", "facts": "engagement_facts",
	"record": "record_coverage", "todo": "coverage_todo", "cells": "list_coverage", "summary": "coverage_summary", "gaps": "coverage_gaps",
	"map": "coverage_map", "resolve": "coverage_resolve", "skip": "coverage_skip",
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
		if (name == "tasks" || name == "engagements") && mcpTaskCoverageActions[act] {
			if err := mcpEngagementArgs(args); err != nil {
				return mcpErr(err)
			}
		}
		if name == "engagements" && act == "add" && getStr("kind") == "" {
			args["kind"] = "engagement"
		}
		return mcpCallToolRole(role, target, args)
	}

	switch name {
	case "list_findings":
		limit := getInt("limit", 50)
		platform, program := getStr("platform"), getStr("program")
		// "h1 alibaba" is the label form the dashboard shows.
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
		rows, total, err := db.ListFindings(db.FindingFilter{Stage: getStr("stage"), Status: getStr("status"), AI: getStr("ai"), Module: getStr("module"), Finder: getStr("finder"),
			ScanID: getStr("scan_id"), Target: firstNonEmptyStr(getStr("target"), getStr("host")), Q: getStr("q"), Severity: getStr("severity"), Platform: platform,
			Program: program, Report: report, HideClosed: hideClosed, ExcludePrivate: role != mcpRoleAdmin,
			Limit: limit, Offset: getInt("offset", 0)})
		if err != nil {
			return mcpErr(err)
		}
		attachProgramURLs(rows...)
		attachCollabs(rows...)
		hideFromMembers(role == mcpRoleAdmin, rows...)
		for _, f := range rows {
			if f.Collab != nil {
				f.Collab.Bounty, f.Collab.Currency = 0, ""
			}
			f.ReportMD, f.Evidence = "", "" // a report is up to 400 KB
		}
		return mcpText(fmt.Sprintf("%d finding(s) (total %d):\n%s", len(rows), total, mcpJSON(rows)))

	case "get_finding":
		f, err := db.GetFinding(int64(getInt("id", 0)))
		if err != nil {
			return mcpErr(err)
		}
		attachProgramURLs(f)
		attachCollabs(f)
		if role != mcpRoleAdmin && f.Collab != nil {
			f.Collab.Bounty, f.Collab.Currency = 0, ""
		}
		hideFromMembers(role == mcpRoleAdmin, f)
		return mcpText(mcpJSON(withReport(f, role == mcpRoleAdmin)))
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
		if role != mcpRoleAdmin {
			hide := memberMask() // the retest repeats what it looked for and what came back
			rec.Summary, rec.Evidence = hide(rec.Summary), hideInEvidence(rec.Evidence, hide)
		}
		hideFromMembers(role == mcpRoleAdmin, f)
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

	case "create_finding":
		evidence, note := clipEvidence(mcpTrafficEvidence(args))
		f := &db.Finding{Title: getStr("title"), Platform: getStr("platform"), Severity: strings.ToLower(getStr("severity")),
			Host: getStr("host"), Program: getStr("program"), CVE: strings.ToUpper(getStr("cve")), Status: getStr("status"),
			MatchedAt: getStr("matched_at"), Notes: getStr("notes"), ReportRef: getStr("report_ref"), Source: "mcp",
			Evidence: evidence}
		if f.Title == "" {
			return mcpErr(fmt.Errorf("title is required"))
		}
		if score, _, err := argCVSS(args["cvss"]); err != nil {
			return mcpErr(err)
		} else {
			f.CVSS = score
		}
		if v := getStr("cvss"); strings.HasPrefix(v, "CVSS:") && !strings.Contains(f.Notes, v) {
			f.Notes = strings.TrimSpace(f.Notes + "\n\n" + v) // the report is written from the notes
		}
		if f.Platform == "" {
			f.Platform = "other"
		}
		if mcpConfirms(f.Status) {
			return mcpErr(mcpNewNotReady(f.Status))
		}
		// PoC-gated severity: a High/Critical or reportable finding needs a PoC.
		if err := db.CheckPoCGate(f.Severity, f.Status, f.Evidence, f.PocRef); err != nil {
			return mcpErr(err)
		}
		if err := db.CreateFinding(f); err != nil {
			return mcpErr(err)
		}
		if md, _ := args["report_md"].(string); strings.TrimSpace(md) != "" {
			if err := bulkAttachReport(f.ID, bulkFindingIn{ReportMD: md}, role == mcpRoleAdmin); err != nil {
				return mcpErr(fmt.Errorf("created finding #%d, but its report did not save: %w", f.ID, err))
			}
		} else if list, _ := storedExchanges(f); len(list) > 0 {
			_ = askWriteup(f.ID, db.WriteupDraft, role == mcpRoleAdmin)
		}
		return mcpText(strings.TrimSpace(fmt.Sprintf("created finding #%d\n%s", f.ID, note)))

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
			ev := mcpTrafficEvidence(args)
			e.Evidence = &ev
		}
		if score, set, err := argCVSS(args["cvss"]); err != nil {
			return mcpErr(err)
		} else if set {
			e.CVSS = &score
		}
		before, _ := db.GetFinding(id)
		if e.Status != nil && mcpConfirms(*e.Status) {
			if e.ReportMD != nil && before != nil && *e.ReportMD != before.ReportMD {
				return mcpErr(fmt.Errorf("nothing was changed: the readiness check knows only the report there is now. Save report_md first, without a status, wait for its check (write_finding_report with the id shows it), then set the status"))
			}
			if err := mcpNotReady(id); err != nil {
				return mcpErr(err)
			}
		}
		if before != nil && role != mcpRoleAdmin {
			if err := keepHidden(before, &e); err != nil {
				return mcpErr(err)
			}
		}
		note := ""
		if e.Evidence != nil {
			*e.Evidence, note = clipEvidence(*e.Evidence)
		}
		if e.ReportMD != nil && before != nil {
			text := keepWriteupSecrets(id, *e.ReportMD)
			e.ReportMD = &text
		}
		cp, hasCollab, err := mcpCollabPatch(args)
		if err != nil {
			return mcpErr(err)
		}
		if e != (db.FindingEdit{}) || !hasCollab {
			if err := db.UpdateFindingFields(id, e); err != nil {
				return mcpErr(err)
			}
			afterFindingEdit(id, e, before, role == mcpRoleAdmin)
		}
		if hasCollab {
			if _, err := db.SetFindingCollab(id, cp, "agent"); err != nil {
				return mcpErr(err)
			}
		}
		f, _ := db.GetFinding(id)
		attachCollabs(f)
		hideFromMembers(role == mcpRoleAdmin, f)
		out := []map[string]any{{"type": "text", "text": mcpJSON(withReport(f, role == mcpRoleAdmin))}}
		if note != "" {
			out = append(out, map[string]any{"type": "text", "text": note})
		}
		return map[string]any{"content": out}

	case "bulk_update_findings":
		ids := mcpIDs(args["ids"])
		st := getStr("status")
		if len(ids) == 0 || len(ids) > 1000 {
			return mcpErr(fmt.Errorf("ids: 1-1000 finding ids"))
		}
		if mcpConfirms(st) {
			if err := mcpNotReady(ids...); err != nil {
				return mcpErr(err)
			}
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
	// specific verdict). One id or many; of the old per-field tools,
	// set_finding_stage / update_finding_status / bulk_update_findings still
	// answer.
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
		if mcpConfirms(label, status, verdict) {
			if err := mcpNotReady(ids...); err != nil {
				return mcpErr(err)
			}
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
				if !slices.Contains(findingVerdicts, verdict) {
					return mcpErr(fmt.Errorf("verdict must be one of %s", strings.Join(findingVerdicts, ", ")))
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
		if role != mcpRoleAdmin {
			ids = slices.DeleteFunc(ids, db.FindingIsPrivate) // skipped like one that is not there, as on the dashboard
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
		if mcpConfirms(getStr("status")) {
			if err := mcpNotReady(int64(getInt("id", 0))); err != nil {
				return mcpErr(err)
			}
		}
		if err := db.UpdateFindingStatus(int64(getInt("id", 0)), getStr("status"), getStr("report_ref"), getStr("notes")); err != nil {
			return mcpErr(err)
		}
		return mcpText("updated")

	case "set_finding_stage":
		if mcpConfirms(getStr("stage")) {
			if err := mcpNotReady(int64(getInt("id", 0))); err != nil {
				return mcpErr(err)
			}
		}
		out, warns, err := applyFindingStage(int64(getInt("id", 0)), getStr("stage"))
		if err != nil {
			return mcpErr(err)
		}
		msg := "stage set"
		if len(warns) > 0 {
			msg += " (" + strings.Join(warns, "; ") + ")"
		}
		hideFromMembers(role == mcpRoleAdmin, out)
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
		if withLog, _ := args["log"].(bool); withLog {
			return mcpText(mcpJSON(map[string]any{"scan": mcpScanDetail(rec), "log": mcpScanLog(rec.ScanID)}))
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
		d, err := cveDetailOf(strings.ToUpper(getStr("cve")), mcpScanRefHider(role))
		if errors.Is(err, db.ErrCVENotFound) {
			return mcpErr(fmt.Errorf("CVE not tracked"))
		}
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(d))

	case "port_lookup":
		rows, total, err := db.ListHostPorts(getStr("host"), 0, getInt("limit", 100))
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
		return mcpWriteReport(role, args)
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
		return mcpCoverageResolve(args, getStr("note"))
	case "coverage_skip":
		return mcpCoverageSkip(args, getStr("note"))
	case "search_assets":
		return mcpSearchAssets(role, getStr("tab"), getStr("q"), getInt("limit", 50))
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
	case "reveal_credential":
		return mcpRevealCredential(int64(getInt("id", 0)), getStr("platform"), getStr("program"))
	case "program_info":
		platform, handle := mcpProgramRef(getStr("platform"), getStr("handle"), getStr("program"))
		return mcpProgramInfoView(platform, handle, role != mcpRoleAdmin)
	case "program_policy":
		platform, handle := mcpProgramRef(getStr("platform"), getStr("handle"), getStr("program"))
		return mcpProgramPolicy(platform, handle, getInt("offset", 0))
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
			FindingID: int64(getInt("finding_id", 0)), OffersBounty: bounty, Member: role != mcpRoleAdmin,
		})

	case "program_accounts":
		platform, handle := mcpProgramRef(getStr("platform"), getStr("handle"), getStr("program"))
		platform = strings.ToLower(platform)
		if id := int64(getInt("finding_id", 0)); id > 0 && handle == "" {
			p, h, err := findingProgramRef(fmt.Sprint(id), role == mcpRoleAdmin)
			if err != nil {
				return mcpErr(err)
			}
			platform, handle = p, h
		}
		if !validProgramRef(platform, handle) {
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
		for i, row := range rows { // before the first one is written
			if status := applyBulkDefaults(row, defaults).Status; mcpConfirms(status) {
				return mcpErr(fmt.Errorf("nothing was added, finding %d (%s): %w", i+1, clipStr(row.Title, 80), mcpNewNotReady(status)))
			}
		}
		dry, _ := args["dry_run"].(bool)
		dupes, _ := args["allow_duplicates"].(bool)
		res := runBulkAdd(rows, defaults, dry, dupes, role != mcpRoleAdmin)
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
		msg, err := PauseScanByID(getStr("scan_id"))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(msg)
	case "resume_scan":
		msg, err := ResumeScanByID(getStr("scan_id"), mcpActorOf(role))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(msg)
	case "rescan_scan":
		return mcpScanPageAction(apiRescan, getStr("scan_id"), role)
	case "resume_scan_run":
		return mcpScanPageAction(apiResumeScanFromCheckpoint, getStr("scan_id"), role)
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
		info, _ := args["include_info"].(bool)
		queueScanImport(scanImport{ScanID: id, Reason: "mcp import", IncludeInfo: info}, true)
		return mcpText(fmt.Sprintf("queued import of %s (include_info=%v)", id, info))
	case "sync_platform_reports":
		go func() {
			defer utils.RecoverPanic("submissions-sync:mcp")
			runSubmissionsSync()
		}()
		return mcpText("reading the reports of all platforms now; one that no finding has a link to gets a finding")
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
	case "engagement_observe", "engagement_fact", "engagement_facts":
		return mcpEngagementFacts(role, name, args)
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
			"sync": moneySyncStates(accts, time.Now()),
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
				total, wallets, err := moneyBinanceTotalUSDT(k, s)
				if err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				if _, err := moneyStoreAccount(moneyBinanceAccount(total, wallets)); err != nil {
					return map[string]any{"ok": false, "error": err.Error()}
				}
				imported, skipped := moneyBinanceImportHistory(k, s)
				return map[string]any{"ok": true, "total_usdt": total, "wallets": wallets, "imported": imported, "skipped": skipped}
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
		if f.Verdict = strings.ToLower(getStr("verdict")); f.Verdict == "none" {
			f.Verdict = ""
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
		saved, _ := db.CVETemplateSources(ids)
		var b strings.Builder
		fmt.Fprintf(&b, "%d CVE(s) (total %d)\n", len(rows), total)
		for _, r := range rows {
			// Retroactive PoC-author blocklist: drop now-blocked proofs / un-confirm.
			cveRadarFilterProofs(r)
			run := runs[r.CVEID]
			line := fmt.Sprintf("%s | CVSS %.1f | %s | poc=%t | run=%s", r.CVEID, r.CVSSScore, firstNonEmptyStr(r.AttackVector, "vector ?"),
				r.PoCPublished, db.CVERunState(r, run))
			if r.PoCPublished && r.PoCKind != "" {
				line += " | poc_kind " + r.PoCKind
			}
			if run != nil {
				line += fmt.Sprintf(" (pocday %s, %d hits)", run.Status, run.Hits)
			}
			if r.ValidatedAt > 0 {
				line += " | validated"
			}
			if s := saved[r.CVEID]; s != "" {
				line += " | " + pocdaySourceLabel(s) + " template saved"
			}
			if r.Label != "" {
				line += " | label " + r.Label
			}
			fmt.Fprintf(&b, "%s | %s\n", line, clipText(r.Description, 140))
		}
		return mcpText(b.String())
	case "remove_cves", "restore_cves":
		list := strings.Fields(getStr("cve"))
		if raw, ok := args["cves"].([]any); ok {
			for _, v := range raw {
				s, _ := v.(string)
				list = append(list, s)
			}
		}
		ids, err := cveIDList(list)
		if err != nil {
			return mcpErr(err)
		}
		if name == "restore_cves" {
			n, err := restoreCVEs(ids)
			if err != nil {
				return mcpErr(err)
			}
			return mcpText(fmt.Sprintf("%d CVE(s) restored", n))
		}
		n, err := db.RemoveCVEs(ids, getStr("reason"), "MCP")
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%d CVE(s) removed for good (%d were removed before)", n, len(ids)-n))
	case "set_cve_verdict":
		cve := strings.ToUpper(getStr("cve"))
		verdict, ok := cveVerdictOf(getStr("verdict"))
		if _, given := args["verdict"].(string); !given || !ok {
			return mcpErr(errors.New(cveVerdictHelp))
		}
		if err := db.SetCVEVerdict(cve, verdict, getStr("reason"), "MCP"); err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%s verdict: %s", cve, firstNonEmptyStr(verdict, "none")))
	case "set_cve_template":
		cve := strings.ToUpper(getStr("cve"))
		text, _ := args["template"].(string)
		t, status, why := cveSaveTemplate(cve, text, pocdayAgentSource, "MCP")
		if status != 0 {
			return mcpErr(errors.New(why))
		}
		note := "nothing was started; pocday_run asks for a scan with it"
		if run, _ := db.GetPocdayRun(cve); run != nil && run.Status == pocdayAwaiting {
			note = "it waits for the operator's approval on the CVE Radar page; nothing runs before that"
		}
		return mcpText(fmt.Sprintf("template %s saved on %s: %s", t.TemplateID, cve, note))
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
	case "schedules":
		return mcpSchedules(role, args)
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
		if !mcpToolAllowed(role, name) {
			auditActor("mcp-member:"+mcpMemberLabel(memberID), "mcp.member.denied", name, "")
			resp["result"] = mcpErr(fmt.Errorf("tool %q is not available to this MCP token (member access)", name))
			break
		}
		if err := mcpFitArgs(name, args); err != nil {
			resp["result"] = mcpErr(err)
			break
		}
		if fn := mcpRoleTools[name]; fn != nil {
			// Role-aware tools get the bearer-derived role (never an argument).
			actor := "mcp-admin"
			if role == mcpRoleMember {
				actor = "mcp-member:" + mcpMemberLabel(memberID)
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
	gmailSettingKey:            true,
	// Human approval of CVE scans is the operator's call, never an agent's.
	"cve_scan_approval": true,
	// So is what hunts may do with mailboxes and payments.
	strings.ToLower(allowSensitiveEnv): true,
}

// mcpSecretKeyShape reports whether a value looks like a credential (masked
// in listings/reads so secrets never flow through an AI context window).
func mcpSecretKeyShape(key string) bool {
	k := strings.ToUpper(key)
	// Whoever has the address of a webhook can post there.
	if strings.Contains(k, "WEBHOOK") && !strings.Contains(k, "MUTE") {
		return true
	}
	for _, p := range []string{"TOKEN", "SECRET", "PASSWORD", "API_KEY"} {
		if strings.Contains(k, p) {
			return true
		}
	}
	// AutoAR up to v7.11 saved MCP servers for hunts here whole, with their tokens.
	return strings.HasSuffix(k, "_KEY") || strings.HasPrefix(k, "HUNT_CONN_")
}

func mcpMask(key, v string) string {
	if !mcpSecretKeyShape(key) {
		return v
	}
	if v == "" {
		return ""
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
		if key == huntAliasesKey {
			aliases, err := parseHuntAliases(value)
			if err != nil {
				return mcpErr(err)
			}
			value = strings.Join(aliases, ", ")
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
	if scanID == "" || scanID == "." || scanID == ".." || strings.ContainsAny(scanID, " /\\") {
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
