package api

import (
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func mcpToolText(t *testing.T, res map[string]any) (string, bool) {
	t.Helper()
	isErr, _ := res["isError"].(bool)
	content, ok := res["content"].([]map[string]any)
	if !ok || len(content) == 0 {
		t.Fatalf("no content in result: %v", res)
	}
	text, _ := content[0]["text"].(string)
	return text, isErr
}

func TestMCPRevealSetting(t *testing.T) {
	withTestSQLite(t)
	t.Setenv("GITHUB_TOKEN", "ghp_testvalue123")

	// happy path: allowlisted, secret-shaped key comes back UNMASKED
	text, isErr := mcpToolText(t, mcpCallTool("reveal_setting", map[string]any{"key": "GITHUB_TOKEN"}))
	if isErr || text != "ghp_testvalue123" {
		t.Fatalf("reveal_setting GITHUB_TOKEN = %q err=%v; want unmasked value", text, isErr)
	}

	// the MCP token and the JWT secret are never revealable
	for _, k := range []string{"mcp_token", "local_auth_jwt_secret"} {
		if _, isErr := mcpToolText(t, mcpCallTool("reveal_setting", map[string]any{"key": k})); !isErr {
			t.Errorf("reveal_setting %q should be denied", k)
		}
	}
	// a key outside the persisted allowlist 404s rather than probing env
	if _, isErr := mcpToolText(t, mcpCallTool("reveal_setting", map[string]any{"key": "HOME"})); !isErr {
		t.Error("reveal_setting of a non-persisted key should be refused")
	}
}

func TestMCPAccountTools(t *testing.T) {
	withTestSQLite(t)
	id, err := db.UpsertBBPAccount(db.BBPAccount{
		Platform: "yeswehack", Label: "main", Username: "hunter",
		Email: "h@example.com", Token: "ywh-secret-token", Password: "pw123", TOTPSecret: "BASE32SEED", Enabled: true,
	})
	if err != nil {
		t.Fatalf("seed account: %v", err)
	}

	// list_accounts must NOT carry any secret
	listText, isErr := mcpToolText(t, mcpCallTool("list_accounts", map[string]any{}))
	if isErr {
		t.Fatalf("list_accounts error: %s", listText)
	}
	for _, leak := range []string{"ywh-secret-token", "pw123", "BASE32SEED"} {
		if strings.Contains(listText, leak) {
			t.Errorf("list_accounts leaked secret %q: %s", leak, listText)
		}
	}
	if !strings.Contains(listText, "hunter") {
		t.Errorf("list_accounts missing username: %s", listText)
	}

	// reveal_account returns the full credentials
	revText, isErr := mcpToolText(t, mcpCallTool("reveal_account", map[string]any{"id": float64(id)}))
	if isErr {
		t.Fatalf("reveal_account error: %s", revText)
	}
	for _, want := range []string{"ywh-secret-token", "pw123", "BASE32SEED"} {
		if !strings.Contains(revText, want) {
			t.Errorf("reveal_account missing %q: %s", want, revText)
		}
	}
	// unknown id errors
	if _, isErr := mcpToolText(t, mcpCallTool("reveal_account", map[string]any{"id": float64(999999)})); !isErr {
		t.Error("reveal_account of unknown id should error")
	}
}

func TestMCPCredentialTools(t *testing.T) {
	withTestSQLite(t)
	if _, err := db.UpsertProgramCredential(db.ProgramCredential{
		Platform: "yeswehack", ProgramSlug: "acme", ProgramTitle: "Acme Corp",
		AccountLabel: "main", Status: db.CredStatusClaimed, Login: "test@acme.example", Secret: "tester-pass",
	}); err != nil {
		t.Fatalf("seed credential: %v", err)
	}

	// list_credentials is redacted — has_secret true, but no secret value
	listText, isErr := mcpToolText(t, mcpCallTool("list_credentials", map[string]any{}))
	if isErr {
		t.Fatalf("list_credentials error: %s", listText)
	}
	if strings.Contains(listText, "tester-pass") {
		t.Errorf("list_credentials leaked the secret: %s", listText)
	}
	if !strings.Contains(listText, "\"has_secret\": true") {
		t.Errorf("list_credentials should flag has_secret: %s", listText)
	}

	// reveal_credential by program resolves the claimed row and returns the secret
	revText, isErr := mcpToolText(t, mcpCallTool("reveal_credential", map[string]any{"program": "acme"}))
	if isErr {
		t.Fatalf("reveal_credential by program error: %s", revText)
	}
	if !strings.Contains(revText, "tester-pass") || !strings.Contains(revText, "test@acme.example") {
		t.Errorf("reveal_credential missing login/secret: %s", revText)
	}

	// unknown program errors
	if _, isErr := mcpToolText(t, mcpCallTool("reveal_credential", map[string]any{"program": "nosuchprog"})); !isErr {
		t.Error("reveal_credential of unknown program should error")
	}
}
