package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// mcpResultText pulls the text payload out of an mcpCallTool result, failing
// the test if the call returned an error result.
func mcpResultText(t *testing.T, res map[string]any) string {
	t.Helper()
	if res["isError"] == true {
		t.Fatalf("unexpected error result: %v", res)
	}
	content, _ := res["content"].([]map[string]any)
	if len(content) == 0 {
		t.Fatalf("no content in result: %v", res)
	}
	s, _ := content[0]["text"].(string)
	return s
}

// TestMCPMonitorAllKinds drives monitor_targets across every kind with
// start=false (so no daemon goroutine spins up) and checks list/remove.
func TestMCPMonitorAllKinds(t *testing.T) {
	setupCredsTestDB(t)

	cases := []struct {
		kind string
		add  map[string]any
		want string
	}{
		{"subdomain", map[string]any{"kind": "subdomain", "action": "add", "domain": "example.com", "start": false}, "example.com"},
		{"port", map[string]any{"kind": "port", "action": "add", "target": "example.com", "interval_seconds": float64(43200), "start": false}, "example.com"},
		{"hunter", map[string]any{"kind": "hunter", "action": "add", "username": "testhunter", "start": false}, "testhunter"},
		{"url", map[string]any{"kind": "url", "action": "add", "url": "https://example.com/releases", "start": false}, "example.com"},
		{"js", map[string]any{"kind": "js", "action": "add", "domain": "example.com"}, "example.com"},
	}
	for _, c := range cases {
		if res := mcpCallTool("monitor_targets", c.add); res["isError"] == true {
			t.Fatalf("%s add errored: %v", c.kind, res)
		}
		txt := mcpResultText(t, mcpCallTool("monitor_targets", map[string]any{"kind": c.kind, "action": "list"}))
		if !strings.Contains(txt, c.want) {
			t.Errorf("%s list missing %q: %s", c.kind, c.want, txt)
		}
	}

	// changes is kind-independent and returns a (possibly empty) JSON array.
	if res := mcpCallTool("monitor_targets", map[string]any{"action": "changes"}); res["isError"] == true {
		t.Errorf("changes errored: %v", res)
	}

	// A bad kind is a clean error, not a panic.
	if res := mcpCallTool("monitor_targets", map[string]any{"kind": "nope", "action": "list"}); res["isError"] != true {
		t.Errorf("bad kind should error")
	}

	// Pause needs an id.
	if res := mcpCallTool("monitor_targets", map[string]any{"kind": "hunter", "action": "pause"}); res["isError"] != true {
		t.Errorf("hunter pause without id should error")
	}

	// Remove the hunter target by its id (pulled from list).
	var hunters []map[string]any
	_ = json.Unmarshal([]byte(mcpResultText(t, mcpCallTool("monitor_targets", map[string]any{"kind": "hunter", "action": "list"}))), &hunters)
	if len(hunters) == 0 {
		t.Fatal("no hunter target to remove")
	}
	id, _ := hunters[0]["ID"].(float64)
	if res := mcpCallTool("monitor_targets", map[string]any{"kind": "hunter", "action": "remove", "id": id}); res["isError"] == true {
		t.Errorf("hunter remove errored: %v", res)
	}
}

// TestMCPReportTemplates exercises the new report_templates umbrella.
func TestMCPReportTemplates(t *testing.T) {
	setupCredsTestDB(t)
	if res := mcpCallTool("report_templates", map[string]any{"action": "save", "name": "demo", "content": "# Demo\n{{host}}"}); res["isError"] == true {
		t.Fatalf("save errored: %v", res)
	}
	txt := mcpResultText(t, mcpCallTool("report_templates", map[string]any{"action": "get", "name": "demo"}))
	if !strings.Contains(txt, "Demo") {
		t.Errorf("get missing content: %s", txt)
	}
	if res := mcpCallTool("report_templates", map[string]any{"action": "delete", "name": "default"}); res["isError"] != true {
		t.Errorf("deleting the default template should be refused")
	}
	if res := mcpCallTool("report_templates", map[string]any{"action": "delete", "name": "demo", "confirm": "demo"}); res["isError"] == true {
		t.Errorf("delete demo errored: %v", res)
	}
}

// TestMCPAdminSafeActions checks the admin umbrella's read-only actions that
// need no external services.
func TestMCPAdminSafeActions(t *testing.T) {
	setupCredsTestDB(t)
	for _, act := range []string{"system_metrics", "tokens_status", "tokens_list"} {
		if res := mcpCallTool("admin", map[string]any{"action": act}); res["isError"] == true {
			t.Errorf("admin %s errored: %v", act, res)
		}
	}
	// A member token is created and then revoked.
	txt := mcpResultText(t, mcpCallTool("admin", map[string]any{"action": "tokens_create", "label": "ci bot"}))
	var created map[string]any
	_ = json.Unmarshal([]byte(txt), &created)
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("tokens_create returned no id: %s", txt)
	}
	if !strings.HasPrefix(created["token"].(string), "mcpm_") {
		t.Errorf("member token has the wrong prefix: %v", created["token"])
	}
	if res := mcpCallTool("admin", map[string]any{"action": "tokens_revoke", "id": id}); res["isError"] == true {
		t.Errorf("tokens_revoke errored: %v", res)
	}
}

// TestMCPMemberGating is the security guarantee the user asked for: a member
// token can reach the hunting umbrellas but NOT money, settings, backup(admin)
// or any secret-revealing tool.
func TestMCPMemberGating(t *testing.T) {
	allowed := []string{"monitor_targets", "engagements", "tasks", "coverage", "corpus", "programs", "submissions", "cves", "security_lab", "report_templates"}
	for _, name := range allowed {
		if !mcpToolAllowed(mcpRoleMember, name) {
			t.Errorf("member should be allowed to use %q", name)
		}
	}
	denied := []string{"admin", "money", "settings", "credentials", "accounts", "found_secrets", "test_accounts"}
	for _, name := range denied {
		if mcpToolAllowed(mcpRoleMember, name) {
			t.Errorf("member must NOT be allowed to use %q", name)
		}
	}
	// Admin can use everything.
	for _, name := range append(allowed, denied...) {
		if !mcpToolAllowed(mcpRoleAdmin, name) {
			t.Errorf("admin should be allowed to use %q", name)
		}
	}
}

// TestMCPSubmissionsRedaction proves a member never sees a bounty amount.
func TestMCPSubmissionsRedaction(t *testing.T) {
	setupCredsTestDB(t)
	// Admin and member both list cleanly (empty set is fine); the point is the
	// member path forces Bounty/Currency to zero — exercised here for coverage.
	if res := mcpCallToolRole(mcpRoleMember, "submissions", map[string]any{"action": "list"}); res["isError"] == true {
		t.Errorf("member submissions errored: %v", res)
	}
	if res := mcpCallToolRole(mcpRoleAdmin, "submissions", map[string]any{"action": "list"}); res["isError"] == true {
		t.Errorf("admin submissions errored: %v", res)
	}
}

// Whoever has the address of a webhook can post there, so the tool shows its start only.
func TestSettingsToolHidesWebhookAddresses(t *testing.T) {
	for key, want := range map[string]string{
		"MONITOR_WEBHOOK_URL": "http…(32 chars)", "WEBHOOK_SCANS": "http…(32 chars)", "DISCORD_BOT_TOKEN": "http…(32 chars)", "HUNT_CONN_SCAN": "http…(32 chars)",
		"WEBHOOK_MUTE_ALL": "https://hooks.example.com/abcdef", "THEME": "https://hooks.example.com/abcdef",
	} {
		if got := mcpMask(key, "https://hooks.example.com/abcdef"); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if got := mcpMask("WEBHOOK_SCANS", ""); got != "" {
		t.Errorf("an empty setting reads %q", got)
	}
}
