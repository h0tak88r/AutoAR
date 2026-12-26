package api

import (
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The agent saves the accounts it registers on a host and gets them back next
// time: passwords never show in add or list output, reveal is by id, and
// every add / reveal / delete is in the audit log without the password.
func TestMCPTestAccounts(t *testing.T) {
	withTestDB(t)
	pass := "fixture-" + strings.Repeat("p", 6) + "-41" // built at runtime: not a real credential

	text, isErr := mcpToolText(t, mcpCallTool("test_accounts", map[string]any{
		"action": "add", "login_url": "https://app.example.com/login", "login": "attacker@example.com",
		"secret": pass, "role": "attacker", "note": "org 7 owner", "agent": "autoar-hunter",
	}))
	if isErr || !strings.Contains(text, "stored test account #1") || !strings.Contains(text, "on app.example.com") {
		t.Fatalf("add: %s", text)
	}
	if strings.Contains(text, pass) {
		t.Errorf("add echoed the password: %s", text)
	}
	// Saving the same login again updates the row instead of adding one.
	text, _ = mcpToolText(t, mcpCallTool("test_accounts", map[string]any{
		"action": "add", "host": "app.example.com", "login": "Attacker@example.com", "secret": pass + "-new",
	}))
	if !strings.Contains(text, "updated test account #1") {
		t.Errorf("re-add: %s", text)
	}
	mcpToolText(t, mcpCallTool("test_accounts", map[string]any{
		"action": "add", "host": "app.example.com", "login": "victim@example.com", "secret": pass, "role": "victim",
	}))
	for _, bad := range []map[string]any{
		{"action": "add", "login": "no-host@example.com"},
		{"action": "add", "host": "app.example.com"},
		{"action": "add", "host": "app.example.com", "login": "x@example.com", "role": "root"},
		{"action": "reveal"},
		{"action": "reveal", "id": float64(999)},
		{"action": "delete"},
	} {
		if _, isErr := mcpToolText(t, mcpCallTool("test_accounts", bad)); !isErr {
			t.Errorf("%v accepted", bad)
		}
	}

	var rows []testAccountRow
	listText := mcpToolJSON(t, "test_accounts", map[string]any{"action": "list", "target": "example.com"}, &rows)
	if strings.Contains(listText, pass) {
		t.Errorf("list leaked a password: %s", listText)
	}
	if len(rows) != 2 || rows[0].Role != "attacker" || !rows[0].HasSecret || rows[0].Note != "org 7 owner" || rows[1].Role != "victim" {
		t.Errorf("list rows = %+v", rows)
	}
	mcpToolJSON(t, "test_accounts", map[string]any{"action": "list", "target": "app.example.com", "role": "victim"}, &rows)
	if len(rows) != 1 || rows[0].Login != "victim@example.com" {
		t.Errorf("role filter rows = %+v", rows)
	}

	var full db.TargetTestAccount
	mcpToolJSON(t, "test_accounts", map[string]any{"action": "reveal", "id": float64(1)}, &full)
	if full.Secret != pass+"-new" || full.Login != "Attacker@example.com" || full.Host != "app.example.com" {
		t.Errorf("reveal = %+v", full)
	}

	if text, isErr := mcpToolText(t, mcpCallTool("test_accounts", map[string]any{"action": "delete", "id": float64(2), "confirm": "2"})); isErr {
		t.Errorf("delete: %s", text)
	}
	if _, err := db.GetTargetTestAccount(2); err != db.ErrTestAccountNotFound {
		t.Errorf("deleted row still there: %v", err)
	}

	events, err := db.ListAuditEvents(50, "mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		if strings.Contains(e.Target+e.Detail, pass) {
			t.Errorf("audit event %s carries the password", e.Action)
		}
		seen[e.Action] = true
	}
	for _, want := range []string{"test_account.add", "test_account.update", "test_account.reveal", "test_account.delete"} {
		if !seen[want] {
			t.Errorf("no %s audit event (have %v)", want, seen)
		}
	}
}
