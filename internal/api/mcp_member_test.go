package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
		// The hunt engine's role gets its own decision for every tool.
		_, hunt := mcpHuntTools[tl.Name]
		_, refused := mcpHuntRefused[tl.Name]
		if admin && (hunt || refused) {
			t.Errorf("admin-only tool %q must not be listed for the hunt engine", tl.Name)
		}
		if !admin && hunt == refused {
			t.Errorf("tool %q must be in exactly one of mcpHuntTools / mcpHuntRefused", tl.Name)
		}
		if acts := mcpAliases[tl.Name]; hunt && mcpHuntTools[tl.Name] != nil && acts != nil {
			for _, a := range mcpHuntTools[tl.Name] {
				if acts[a] == "" {
					t.Errorf("the hunt engine's list names %s action %q, which does not exist", tl.Name, a)
				}
			}
		}
	}
	for name := range mcpHuntTools {
		if !advertised[name] {
			t.Errorf("the hunt engine's list names %q, which is not an advertised tool", name)
		}
	}
	for name := range mcpHuntRefused {
		if !advertised[name] {
			t.Errorf("mcpHuntRefused names %q, which is not an advertised tool", name)
		}
	}
	for name := range mcpMemberTools {
		if !advertised[name] {
			t.Errorf("member allowlist names %q, which is not an advertised tool", name)
		}
	}
	for _, must := range []string{"settings", "money", "accounts", "credentials", "found_secrets", "test_accounts", "provision_accounts"} {
		if mcpMemberTools[must] {
			t.Errorf("%s must never be on the member allowlist", must)
		}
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

	// tools/call: umbrella AND internal action names are refused, and the
	// secret never appears in any response.
	denied := []struct {
		name string
		args map[string]any
	}{
		{"settings", map[string]any{"action": "list"}},
		{"settings", map[string]any{"action": "reveal", "key": "SHODAN_API_KEY"}},
		{"list_settings", nil}, {"get_setting", map[string]any{"key": "SHODAN_API_KEY"}},
		{"reveal_setting", map[string]any{"key": "SHODAN_API_KEY"}},
		{"set_setting", map[string]any{"key": "X", "value": "y"}},
		{"money", map[string]any{"action": "overview"}}, {"money_overview", nil}, {"money_accounts", nil},
		{"accounts", map[string]any{"action": "list"}}, {"list_accounts", nil}, {"reveal_account", map[string]any{"id": 1.0}},
		{"credentials", map[string]any{"action": "list"}}, {"reveal_credential", map[string]any{"id": 1.0}},
		{"found_secrets", map[string]any{"action": "list"}}, {"reveal_found_secret", map[string]any{"id": 1.0}},
		{"test_accounts", map[string]any{"action": "list"}}, {"reveal_test_account", map[string]any{"id": 1.0}},
		{"add_test_account", map[string]any{"host": "app.example.com", "login": "m@example.com"}},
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
