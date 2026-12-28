package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

func mcpTestSetup(t *testing.T) (*gin.Engine, string) {
	t.Helper()
	dbtest.Open(t)
	return mcpTestEngine(t)
}

// mcpTestEngine is the endpoint and its admin token, for a test that has a database already.
func mcpTestEngine(t *testing.T) (*gin.Engine, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/mcp", mcpHandle)
	tok := "mcp_test_token_123"
	if err := db.SetSetting("mcp_token", tok); err != nil {
		t.Fatalf("set token: %v", err)
	}
	return r, tok
}

func mcpCall(t *testing.T, r *gin.Engine, tok, method string, params map[string]any, id int) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestMCPProtocol(t *testing.T) {
	r, tok := mcpTestSetup(t)

	// No token → 401.
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no-token = %d, want 401", w.Code)
	}

	// initialize
	code, out := mcpCall(t, r, tok, "initialize", map[string]any{}, 1)
	if code != 200 || out["error"] != nil {
		t.Fatalf("initialize: %d %v", code, out)
	}
	res := out["result"].(map[string]any)
	if res["serverInfo"].(map[string]any)["name"] != "autoar" {
		t.Errorf("serverInfo wrong: %v", res["serverInfo"])
	}

	// tools/list — no tool files a report on a platform: a person submits.
	_, out = mcpCall(t, r, tok, "tools/list", map[string]any{}, 2)
	tools := out["result"].(map[string]any)["tools"].([]any)
	if len(tools) < 10 {
		t.Errorf("tools/list returned %d tools", len(tools))
	}
	for _, tl := range tools {
		name := tl.(map[string]any)["name"].(string)
		if containsSubmit(name) {
			t.Errorf("tool %q violates the no-submission rule", name)
		}
		// Strict clients (Claude Code) drop the whole list on one bad schema:
		// no JSON null anywhere, "required" (when present) is an array, and
		// "properties" is an object.
		schema := tl.(map[string]any)["inputSchema"].(map[string]any)
		if path := firstNullPath(schema, name+".inputSchema"); path != "" {
			t.Errorf("null in tool schema at %s", path)
		}
		if req, ok := schema["required"]; ok {
			if _, isArr := req.([]any); !isArr {
				t.Errorf("%s: required is %T, want an array", name, req)
			}
		}
		if _, ok := schema["properties"].(map[string]any); !ok {
			t.Errorf("%s: properties is not an object", name)
		}
	}

	// unknown method → -32601
	_, out = mcpCall(t, r, tok, "resources/list", map[string]any{}, 3)
	if out["error"] == nil {
		t.Errorf("unknown method must error, got %v", out)
	}
}

func containsSubmit(s string) bool {
	for _, part := range []string{"submit", "send_report", "publish"} {
		if len(s) >= len(part) && s == part || containsFold(s, part) {
			return true
		}
	}
	return false
}

func containsFold(s, sub string) bool {
	ls, lsub := len(s), len(sub)
	if lsub == 0 || ls < lsub {
		return false
	}
	for i := 0; i+lsub <= ls; i++ {
		if equalFold(s[i:i+lsub], lsub, sub) {
			return true
		}
	}
	return false
}

func equalFold(a string, n int, b string) bool {
	for i := 0; i < n; i++ {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 32
		}
		if y >= 'A' && y <= 'Z' {
			y += 32
		}
		if x != y {
			return false
		}
	}
	return true
}

func TestMCPFindingsTools(t *testing.T) {
	r, tok := mcpTestSetup(t)

	// create_finding
	_, out := mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "create_finding",
		"arguments": map[string]any{
			"title": "MCP test finding", "platform": "h1", "severity": "high", "host": "a.example.com",
			"request": "GET /x HTTP/1.1\r\nHost: a.example.com\r\n\r\n", "response": "HTTP/1.1 200 OK\r\n\r\nproof",
		},
	}, 1)
	res := out["result"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if res["isError"] == true || text == "" {
		t.Fatalf("create_finding failed: %v", res)
	}
	var id float64
	if _, err := fmt.Sscanf(text, "created finding #%g", &id); err != nil {
		t.Fatalf("create_finding names no finding: %q", text)
	}

	// list_findings sees it
	_, out = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "list_findings", "arguments": map[string]any{"status": "discovered"},
	}, 2)
	text = out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !containsFold(text, "MCP test finding") {
		t.Errorf("list_findings missing the created finding: %.200s", text)
	}

	// update to validated, once the report is ready
	reportReady(t, int64(id))
	_, out = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name":      "update_finding_status",
		"arguments": map[string]any{"id": id, "status": "validated"},
	}, 3)
	if out["result"].(map[string]any)["isError"] == true {
		t.Errorf("update failed: %v", out["result"])
	}

	// run_scan rejects a bad type (whitelist)
	_, out = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "run_scan", "arguments": map[string]any{"type": "rm -rf"},
	}, 4)
	if out["result"].(map[string]any)["isError"] != true {
		t.Errorf("run_scan accepted a non-whitelisted type: %v", out["result"])
	}
}

func TestMCPSettingsTools(t *testing.T) {
	r, tok := mcpTestSetup(t)
	t.Chdir(t.TempDir()) // a saved setting also goes to ./.env
	t.Setenv("BB_HUNTER_ID", "")
	t.Setenv("FOFA_KEY", "")

	// set + get a plain setting round-trips
	_, _ = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "set_setting", "arguments": map[string]any{"key": "BB_HUNTER_ID", "value": "hello"},
	}, 1)
	_, out := mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "get_setting", "arguments": map[string]any{"key": "BB_HUNTER_ID"},
	}, 2)
	text := out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if text != "hello" {
		t.Errorf("plain setting roundtrip: %q", text)
	}

	// secret-shaped value is masked on read
	_, _ = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "set_setting", "arguments": map[string]any{"key": "FOFA_KEY", "value": "sk-supersecret-value"},
	}, 3)
	_, out = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "get_setting", "arguments": map[string]any{"key": "FOFA_KEY"},
	}, 4)
	text = out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if containsFold(text, "supersecret") {
		t.Errorf("secret leaked unmasked: %q", text)
	}

	// denied keys are refused in both directions
	for _, args := range []map[string]any{
		{"key": "local_auth_jwt_secret", "value": "x"},
		{"key": "mcp_token", "value": "x"},
	} {
		_, out = mcpCall(t, r, tok, "tools/call", map[string]any{"name": "set_setting", "arguments": args}, 5)
		if out["result"].(map[string]any)["isError"] != true {
			t.Errorf("denied key writable: %v", args)
		}
	}
	_, out = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "get_setting", "arguments": map[string]any{"key": "mcp_token"},
	}, 6)
	if out["result"].(map[string]any)["isError"] != true {
		t.Error("mcp_token readable over MCP")
	}
}

func TestMCCPocRunnerTools(t *testing.T) {
	r, tok := mcpTestSetup(t)

	// actionable_cves with an empty tracker returns the friendly empty message
	_, out := mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "actionable_cves", "arguments": map[string]any{},
	}, 1)
	text := out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !containsFold(text, "no actionable CVEs") {
		t.Errorf("empty actionable list: %.100s", text)
	}

	// seed one actionable CVE (PoC confirmed, no template, network, unswept)
	if err := db.UpsertCVE(db.CVERecord{CVEID: "CVE-2026-TEST1", CVSSScore: 9.8,
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}); err != nil {
		t.Fatalf("seed cve: %v", err)
	}
	if err := db.MarkCVEPoC("CVE-2026-TEST1", 9.8, "github", "https://github.com/x/y", 1); err != nil {
		t.Fatalf("mark poc: %v", err)
	}
	_, out = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "actionable_cves", "arguments": map[string]any{},
	}, 2)
	text = out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !containsFold(text, "CVE-2026-TEST1") {
		t.Errorf("actionable list missing seeded cve: %.150s", text)
	}

	// a local-vector CVE with a PoC must NOT be actionable
	if err := db.UpsertCVE(db.CVERecord{CVEID: "CVE-2026-TEST2", CVSSScore: 7.0,
		CVSSVector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}); err != nil {
		t.Fatalf("seed local cve: %v", err)
	}
	_ = db.MarkCVEPoC("CVE-2026-TEST2", 7.0, "github", "https://github.com/x/z", 1)
	_, out = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "actionable_cves", "arguments": map[string]any{},
	}, 3)
	text = out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if containsFold(text, "CVE-2026-TEST2") {
		t.Errorf("local-vector CVE listed as actionable")
	}

	// corpus_filter requires a pattern
	_, out = mcpCall(t, r, tok, "tools/call", map[string]any{
		"name": "corpus_filter", "arguments": map[string]any{},
	}, 4)
	if out["result"].(map[string]any)["isError"] != true {
		t.Error("corpus_filter without pattern must error")
	}
}

// firstNullPath returns the path of the first JSON null under v ("" = none).
func firstNullPath(v any, path string) string {
	switch x := v.(type) {
	case nil:
		return path
	case map[string]any:
		for k, c := range x {
			if p := firstNullPath(c, path+"."+k); p != "" {
				return p
			}
		}
	case []any:
		for i, c := range x {
			if p := firstNullPath(c, fmt.Sprintf("%s[%d]", path, i)); p != "" {
				return p
			}
		}
	}
	return ""
}

// The two batch/visibility tools must be reachable over MCP, not only from the
// dashboard: a hunt that produced several write-ups is exactly the case where
// the agent, not the operator, is holding them.
func TestMCPBulkAddAndProgramAccountsAreCallable(t *testing.T) {
	setupCredsTestDB(t)
	invalidateProgramAccountsCache()
	invalidateHostProgramCache()

	res := mcpCallTool("bulk_add_findings", map[string]any{
		"dry_run": true,
		"findings": []any{
			map[string]any{"title": "IDOR in /api/v2/invoices", "host": "app.example.com", "severity": "high", "cvss": 6.5, "report_md": "# r"},
		},
		"text": "# Open redirect in /go\nHost: go.example.com\nSeverity: low\n",
	})
	if res["isError"] == true {
		t.Fatalf("bulk_add_findings errored: %v", res)
	}
	content, _ := res["content"].([]map[string]any)
	text, _ := content[0]["text"].(string)
	var out bulkAddResult
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("result is not the bulk payload (%v): %s", err, text)
	}
	if out.Total != 2 || out.Created != 0 || len(out.Rows) != 2 {
		t.Fatalf("total=%d created=%d rows=%d — a dry run reports both and writes neither", out.Total, out.Created, len(out.Rows))
	}

	seedProgramsCache(t, ProgramSummary{Platform: "ywh", Handle: "acme", Sources: []string{"0x88"}})
	invalidateProgramAccountsCache()
	card := mcpCallTool("program_accounts", map[string]any{"platform": "ywh", "handle": "acme"})
	if card["isError"] == true {
		t.Fatalf("program_accounts errored: %v", card)
	}
	cc, _ := card["content"].([]map[string]any)
	ct, _ := cc[0]["text"].(string)
	var got programAccountsOut
	if err := json.Unmarshal([]byte(ct), &got); err != nil {
		t.Fatalf("card is not JSON (%v): %s", err, ct)
	}
	if len(got.Holders) != 1 || got.Holders[0].Label != "0x88" {
		t.Errorf("holders = %+v", got.Holders)
	}
}

// The umbrella tools shrink the ADVERTISED surface without dropping any
// capability: every retired tool must still run, via its umbrella's action.
func TestMCPUmbrellaAliasesCoverEveryRetiredTool(t *testing.T) {
	setupCredsTestDB(t)
	advertised := map[string]bool{}
	for i := range mcpTools {
		advertised[mcpTools[i].Name] = true
	}
	// Every alias target is a real handler reachable through mcpCallTool, and
	// is NOT itself advertised any more (so the surface actually shrank).
	seenTargets := map[string]bool{}
	for umbrella, actions := range mcpAliases {
		if now := mcpRetiredTools[umbrella]; now != "" {
			if advertised[umbrella] || !advertised[now] {
				t.Errorf("%q gave way to %q: only that one is advertised", umbrella, now)
			}
			for act, target := range actions {
				if !slices.Contains(slices.Collect(maps.Values(mcpAliases[now])), target) {
					t.Errorf("%s=%s has no action in %q", umbrella, act, now)
				}
			}
		} else if !advertised[umbrella] {
			t.Errorf("umbrella %q is dispatched but not advertised", umbrella)
		}
		for act, target := range actions {
			if advertised[target] {
				t.Errorf("%q (%s=%s) is still advertised separately — surface did not shrink", target, umbrella, act)
			}
			seenTargets[target] = true
		}
		// An unknown action is a clean tool error, not a panic.
		res := mcpCallTool(umbrella, map[string]any{"action": "definitely-not-an-action"})
		if res["isError"] != true {
			t.Errorf("%s with a bogus action should be an error result", umbrella)
		}
	}
	// A representative read-only dispatch actually reaches its handler.
	if res := mcpCallTool("settings", map[string]any{"action": "list"}); res["isError"] == true {
		t.Errorf("settings action=list errored: %v", res)
	}
	if res := mcpCallTool("accounts", map[string]any{"action": "list"}); res["isError"] == true {
		t.Errorf("accounts action=list errored: %v", res)
	}
	// The advertised count is the shrink we intend (20 originals — ai_template
	// was removed with the AI template writer — + 10 findings/platform
	// umbrellas + 1 security_lab umbrella + money + tasks + coverage +
	// found_secrets + blind_xss + poc_blocklist + program_import + test_accounts = 39,
	// then + report_templates + admin for full-platform MCP parity = 41,
	// then + identity_diff (IDOR/BOLA/BFLA engine)
	// + raw_http + race_http (smuggling + race engine)
	// + captured_traffic (recording proxy)
	// + retest_finding (the retester)
	// + knowledge_pack reference tool
	// + binary_recon (static binary recon MVP)
	// + fix_pr (remediation fix-PR drafter)
	// + captcha_bypass_test (CAPTCHA enforcement tester)
	// + bulk_scan (per-platform docker sweep)
	// + apk_recon (static APK recon)
	// + waf_bypass (WAF-bypass PoC helper)
	// + rescan_digest_status (continuous re-scan + digest)
	// + hunt_runs (hunts)
	// + captcha_solve (auto-solve CAPTCHAs via third-party service)
	// + stealth_profile (browser-like HTTP client profiles)
	// + graph (asset map) = 58,
	// then tasks + coverage became engagements = 57.
	// + hunt_approvals, hunt_traffic and hunt_setup (everything of the Hunt pages) = 61.
	// + finding_files (the files of a finding) = 63.
	// + scan_nodes (remote VPSes for heavy scans) = 66.
	// If this changes on purpose, update the number.
	if len(mcpTools) != 66 {
		t.Errorf("advertised tools = %d, want 66", len(mcpTools))
	}
}

// set_finding_label replaces four separate mutation tools; prove the label path
// and the raw-status escape hatch both work, on a batch.
func TestMCPSetFindingLabel(t *testing.T) {
	setupCredsTestDB(t)
	mk := func(title string) int64 {
		f := &db.Finding{Title: title, Status: "discovered", Severity: "high", FKey: "k-" + title}
		if err := db.CreateFinding(f); err != nil {
			t.Fatalf("seed: %v", err)
		}
		return f.ID
	}
	a, b := mk("a"), mk("b")
	res := mcpCallTool("set_finding_label", map[string]any{"ids": []any{float64(a), float64(b)}, "label": "not_reportable"})
	if res["isError"] == true {
		t.Fatalf("set label errored: %v", res)
	}
	for _, id := range []int64{a, b} {
		g, _ := db.GetFinding(id)
		if g.Status != "rejected" {
			t.Errorf("finding %d status=%s, want rejected", id, g.Status)
		}
	}
	// Raw-status escape hatch: reach a state the four labels don't expose.
	reportReady(t, a)
	if res := mcpCallTool("set_finding_label", map[string]any{"id": float64(a), "status": "drafted"}); res["isError"] == true {
		t.Fatalf("raw status errored: %v", res)
	}
	if g, _ := db.GetFinding(a); g.Status != "drafted" {
		t.Errorf("finding %d status=%s, want drafted", a, g.Status)
	}
	// No target at all is a clean error.
	if res := mcpCallTool("set_finding_label", map[string]any{"label": "reportable"}); res["isError"] != true {
		t.Error("set_finding_label with no id/ids should error")
	}
}
