package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Every advertised tool must be classified exactly once, so a new tool is never
// silently handed to member tokens (or silently left unclassified).
func TestMCPEveryToolClassified(t *testing.T) {
	advertised := map[string]bool{}
	for _, tl := range mcpTools {
		advertised[tl.Name] = true
		_, admin := mcpAdminOnlyTools[tl.Name]
		if mcpMemberTools[tl.Name] == admin {
			t.Errorf("tool %q must be in exactly one of mcpMemberTools / mcpAdminOnlyTools", tl.Name)
		}
	}
	for name := range mcpMemberTools {
		if !advertised[name] && mcpRetiredTools[name] == "" { // a former name still answers
			t.Errorf("member allowlist names %q, which is not an advertised tool", name)
		}
	}
	if len(mcpAdminOnlyTools) != 2 || mcpMemberTools["money"] || mcpMemberTools["captcha_solve"] {
		t.Errorf("the tools closed to members: %v, want money and captcha_solve", mcpAdminOnlyTools)
	}
}

func mcpMemberIssue(t *testing.T, label string) (string, string) {
	t.Helper()
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_sub", "admin"); c.Set("auth_role", "admin") })
	r.POST("/api/mcp/member-tokens", apiMCPMemberTokenCreate)
	body, _ := json.Marshal(map[string]string{"label": label})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/mcp/member-tokens", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("create member token: %d %s", w.Code, w.Body.String())
	}
	var out struct{ ID, Token string }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if !strings.HasPrefix(out.Token, mcpMemberTokenPrefix) || out.ID == "" {
		t.Fatalf("bad create response: %s", w.Body.String())
	}
	return out.ID, out.Token
}

func TestMCPMemberTokenAccess(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	const secret = "sk_live_SHOULD_NEVER_LEAK_9f3a"
	if err := db.SetSetting("SHODAN_API_KEY", secret); err != nil {
		t.Fatal(err)
	}
	id, tok := mcpMemberIssue(t, "teammate agent")

	// Stored only as a hash.
	if raw, _ := db.GetSetting(mcpMemberTokensKey); strings.Contains(raw, tok) || !strings.Contains(raw, mcpHashToken(tok)) {
		t.Fatalf("member token must be stored hashed only")
	}

	// tools/list: hunting tools yes, sensitive tools no.
	_, out := mcpCall(t, r, tok, "tools/list", map[string]any{}, 1)
	listed := map[string]bool{}
	for _, tl := range out["result"].(map[string]any)["tools"].([]any) {
		listed[tl.(map[string]any)["name"].(string)] = true
	}
	if !listed["list_findings"] || !listed["run_scan"] {
		t.Errorf("member tools/list misses hunting tools: %v", listed)
	}
	for name := range mcpAdminOnlyTools {
		if listed[name] {
			t.Errorf("member tools/list exposes admin-only %q", name)
		}
	}

	// tools/call: nothing of the four pages, by the tool or by an internal action name, and
	// the key never appears in any response.
	denied := []struct {
		name string
		args map[string]any
	}{
		{"settings", map[string]any{"action": "reveal", "key": "SHODAN_API_KEY"}},
		{"settings", map[string]any{"action": "get", "key": "SHODAN_API_KEY"}},
		{"settings", map[string]any{"action": "set", "key": "SHODAN_API_KEY", "value": "y"}},
		{"list_settings", nil}, {"get_setting", map[string]any{"key": "SHODAN_API_KEY"}},
		{"reveal_setting", map[string]any{"key": "SHODAN_API_KEY"}},
		{"set_setting", map[string]any{"key": "X", "value": "y"}},
		{"money", map[string]any{"action": "overview"}}, {"money_overview", nil}, {"money_accounts", nil},
		{"accounts", map[string]any{"action": "share", "id": 1.0}},
		{"admin", map[string]any{"action": "activity_log"}}, {"admin", map[string]any{"action": "keys_status"}},
		{"admin", map[string]any{"action": "tokens_list"}}, {"admin", map[string]any{"action": "tokens_create", "label": "x"}},
		{"admin", map[string]any{"action": "pd_keys_test"}}, {"admin", map[string]any{"action": "backup_run"}},
		{"captcha_solve", nil},
	}
	for i, d := range denied {
		args := d.args
		if args == nil {
			args = map[string]any{}
		}
		code, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": d.name, "arguments": args}, 10+i)
		b, _ := json.Marshal(out)
		if code != 200 || !strings.Contains(string(b), "not available to this MCP token") {
			t.Errorf("member call %s not refused: %d %s", d.name, code, b)
		}
		if strings.Contains(string(b), secret) {
			t.Errorf("member call %s leaked the secret", d.name)
		}
	}

	// The rest of Settings is a member's too, without a word on what is closed.
	for i, c := range []struct {
		name string
		args map[string]any
	}{
		{"settings", map[string]any{"action": "list"}}, {"accounts", map[string]any{"action": "list"}}, {"credentials", map[string]any{"action": "list"}},
		{"found_secrets", map[string]any{"action": "list"}}, {"test_accounts", map[string]any{"action": "list"}}, {"admin", map[string]any{"action": "system_metrics"}},
		{"claude_plans", map[string]any{"action": "list"}}, {"anthropic_keys", map[string]any{"action": "list"}}, {"scan_nodes", map[string]any{"action": "list"}},
	} {
		_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": c.name, "arguments": c.args}, 60+i)
		b, _ := json.Marshal(out)
		if res, _ := out["result"].(map[string]any); res == nil || res["isError"] == true {
			t.Errorf("%s %v for a member: %s", c.name, c.args, b)
		}
		for _, no := range []string{secret, "SHODAN_API_KEY", mcpMemberTokensKey, "money"} {
			if c.name == "settings" && strings.Contains(string(b), no) {
				t.Errorf("a member's list of settings has %q", no)
			}
		}
	}

	// An allowed tool works.
	_, out = mcpCall(t, r, tok, "tools/call", map[string]any{"name": "list_findings", "arguments": map[string]any{}}, 50)
	if res, _ := out["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Errorf("list_findings for member failed: %v", out)
	}

	// The admin token is unaffected.
	_, out = mcpCall(t, r, adminTok, "tools/list", map[string]any{}, 51)
	if n := len(out["result"].(map[string]any)["tools"].([]any)); n != len(mcpTools) {
		t.Errorf("admin tools/list = %d, want %d", n, len(mcpTools))
	}

	// A forged member-shaped token is rejected.
	if code, _ := mcpCall(t, r, mcpMemberTokenPrefix+strings.Repeat("0", 48), "ping", map[string]any{}, 52); code != http.StatusUnauthorized {
		t.Errorf("forged member token = %d, want 401", code)
	}

	// Revoke: the token stops working at once.
	rr := gin.New()
	rr.DELETE("/api/mcp/member-tokens/:id", apiMCPMemberTokenRevoke)
	w := httptest.NewRecorder()
	rr.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/mcp/member-tokens/"+id, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	if code, _ := mcpCall(t, r, tok, "ping", map[string]any{}, 53); code != http.StatusUnauthorized {
		t.Errorf("revoked member token = %d, want 401", code)
	}
}

// Neither MCP role can read or overwrite the member-token store through the
// settings tool.
func TestMCPMemberStoreNotReachableViaSettings(t *testing.T) {
	if !mcpDeniedSettings[strings.ToLower(mcpMemberTokensKey)] {
		t.Fatal("mcp_member_tokens must be in mcpDeniedSettings")
	}
}

// A member deletes findings by number, but not one of an admin's private scan: it
// is skipped like a number that does not exist.
func TestMCPMemberDeletesNoPrivateFinding(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, tok := mcpMemberIssue(t, "teammate")
	if err := db.SetScanPrivate("p1", "admin", true); err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for _, scan := range []string{"p1", "s1"} {
		f := &db.Finding{Title: "IDOR on orders", Host: scan + ".example.com", ScanID: scan}
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		ids[scan] = f.ID
	}
	del := func(token string, id ...int64) string {
		_, out := mcpCall(t, r, token, "tools/call", map[string]any{"name": "delete_findings", "arguments": map[string]any{"ids": id}}, 1)
		b, _ := json.Marshal(out)
		return string(b)
	}
	there := func(scan string) bool { f, _ := db.GetFinding(ids[scan]); return f != nil }

	if got, none := del(tok, ids["p1"]), del(tok, 99999); got != none || !there("p1") {
		t.Errorf("private finding: %s (still there: %v), a number that does not exist: %s", got, there("p1"), none)
	}
	if got := del(tok, ids["p1"], ids["s1"]); !strings.Contains(got, "1 finding(s) deleted") || !there("p1") || there("s1") {
		t.Errorf("private and shared together: %s", got)
	}
	if got := del(adminTok, ids["p1"]); !strings.Contains(got, "1 finding(s) deleted") || there("p1") {
		t.Errorf("the admin: %s", got)
	}
}

// Adding a program links the findings on its hosts; a member hears of the shared
// ones only.
func TestMCPMemberAddsProgramSeesNoPrivateHost(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, tok := mcpMemberIssue(t, "teammate")
	if err := db.SetScanPrivate("p2", "admin", true); err != nil {
		t.Fatal(err)
	}
	for _, scan := range []string{"p2", "s2"} {
		if err := db.CreateFinding(&db.Finding{Title: "XSS", Host: scan + ".linked.example.org", ScanID: scan}); err != nil {
			t.Fatal(err)
		}
	}
	_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "programs", "arguments": map[string]any{
		"action": "add", "platform": "h1", "handle": "linked", "scope": []string{"*.linked.example.org"}}}, 1)
	text, isErr := mcpRPCText(t, out)
	if isErr || !strings.Contains(text, `"findings_linked": 1`) || !strings.Contains(text, "s2.linked.example.org") || strings.Contains(text, "p2.linked") {
		t.Errorf("a member is told: %s", text)
	}
}

// A program added by hand can name AutoAR's own server. A member's requests go to
// public addresses only, the admin's anywhere in scope.
func TestMCPMemberRequestsStayOffTheServer(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, tok := mcpMemberIssue(t, "teammate")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "from the server itself") }))
	defer srv.Close()
	wafScopeIn(t, hostOf(t, srv.URL))
	for tool, args := range map[string]map[string]any{
		"raw_http":   {"url": srv.URL},
		"race_http":  {"url": srv.URL, "parallel": 2},
		"waf_bypass": {"url": srv.URL + "/", "param": "q", "payload": "x", "success_contains": "itself"},
	} {
		call := func(token string) string {
			_, out := mcpCall(t, r, token, "tools/call", map[string]any{"name": tool, "arguments": args}, 1)
			text, _ := mcpRPCText(t, out)
			return text
		}
		if got := call(tok); strings.Contains(got, "from the server itself") || !strings.Contains(got, "non-public address") {
			t.Errorf("%s as a member: %s", tool, got)
		}
		if got := call(adminTok); !strings.Contains(got, "from the server itself") {
			t.Errorf("%s as the admin: %s", tool, got)
		}
	}
}

// A member's tools read the result files of shared scans on the server and no
// other file: the environment and the database next to them hold every key.
func TestMCPMemberReadsNoOtherFiles(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, tok := mcpMemberIssue(t, "teammate")
	t.Chdir(t.TempDir())
	if err := db.CreateScan(&db.ScanRecord{ScanID: "p1", ScanType: "apkx", Target: "hidden.example.com", Status: "completed", StartedAt: time.Now(), LastUpdate: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetScanPrivate("p1", "admin", true); err != nil {
		t.Fatal(err)
	}
	const mark = "a-stored-key-0001"
	for _, p := range []string{"secrets.env", "new-results/s1/app.bin", "new-results/p1/app.bin"} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("KEY="+mark+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../../secrets.env", "new-results/s1/link.bin"); err != nil {
		t.Fatal(err)
	}
	cwd, _ := os.Getwd()
	read := func(token, path string) bool {
		_, out := mcpCall(t, r, token, "tools/call", map[string]any{"name": "binary_recon", "arguments": map[string]any{"path": path}}, 1)
		b, _ := json.Marshal(out)
		return strings.Contains(string(b), mark)
	}
	for path, member := range map[string]bool{
		"new-results/s1/app.bin":                     true,
		filepath.Join(cwd, "new-results/s1/app.bin"): true,
		"secrets.env":                                false,
		filepath.Join(cwd, "secrets.env"):            false,
		"new-results/../secrets.env":                 false,
		"new-results/s1/link.bin":                    false,
		"new-results/p1/app.bin":                     false,
	} {
		if got := read(tok, path); got != member {
			t.Errorf("member reads %s: %v, want %v", path, got, member)
		}
		if !read(adminTok, path) {
			t.Errorf("admin does not read %s", path)
		}
	}
	_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "apk_recon", "arguments": map[string]any{"path": "secrets.env"}}, 2)
	if b, _ := json.Marshal(out); !strings.Contains(string(b), "result file") {
		t.Errorf("apk_recon opened a file outside the results: %s", b)
	}
}

// The program and the host of a finding from a private scan do not reach a
// member by way of its id.
func TestMemberGetsNoProgramOfAPrivateFinding(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, tok := mcpMemberIssue(t, "teammate")
	if err := db.CreateScan(&db.ScanRecord{ScanID: "p2", ScanType: "domain_run", Target: "hidden.example.com", Status: "completed", StartedAt: time.Now(), LastUpdate: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetScanPrivate("p2", "admin", true); err != nil {
		t.Fatal(err)
	}
	f := &db.Finding{Title: "XSS", Host: "hidden.example.com", Program: "hidden-program", Platform: "bc", ScanID: "p2", Severity: "high"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]any{
		{"action": "accounts", "finding_id": float64(f.ID)},
		{"action": "add", "handle": "mine", "platform": "bc", "finding_id": float64(f.ID)},
	} {
		_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "programs", "arguments": args}, 1)
		if b, _ := json.Marshal(out); !strings.Contains(string(b), "not found") {
			t.Errorf("programs %v: %s", args["action"], b)
		}
	}
}
