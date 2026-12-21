package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// seedFixPRFinding creates a finding to draft a remediation for.
func seedFixPRFinding(t *testing.T, title, module, platform, program string) int64 {
	t.Helper()
	f := &db.Finding{
		Title: title, Module: module, Platform: platform, Program: program,
		Severity: "high", Host: "app.example.com", MatchedAt: "https://app.example.com/api/v2/invoices/42",
		Status: "discovered", FKey: "fkey-" + title,
	}
	if err := db.CreateFinding(f); err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	return f.ID
}

func fixPRResultMap(t *testing.T, res map[string]any) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(mcpResultText(t, res)), &out); err != nil {
		t.Fatalf("unmarshal fix_pr result: %v", err)
	}
	return out
}

// TestFixPRDraftAttached: action=draft writes a remediation draft, infers the
// class, attaches it to the finding (db.GetFindingRemediation returns it), and
// pushes nothing.
func TestFixPRDraftAttached(t *testing.T) {
	setupCredsTestDB(t)
	id := seedFixPRFinding(t, "IDOR in /api/v2/invoices/{id} reads any invoice", "nuclei", "h1", "acme")

	res := mcpCallTool("fix_pr", map[string]any{"action": "draft", "finding_id": float64(id)})
	if res["isError"] == true {
		t.Fatalf("fix_pr draft errored: %v", res)
	}
	out := fixPRResultMap(t, res)
	if out["pushed"] != false {
		t.Errorf("draft must not push: pushed=%v", out["pushed"])
	}
	rem, _ := out["remediation"].(map[string]any)
	if rem == nil {
		t.Fatalf("no remediation in result: %v", out)
	}
	if rem["class"] != "idor" {
		t.Errorf("class = %v, want idor", rem["class"])
	}
	if rem["pr_state"] != db.RemediationDraft {
		t.Errorf("pr_state = %v, want %q", rem["pr_state"], db.RemediationDraft)
	}
	if s, _ := rem["summary"].(string); !strings.Contains(strings.ToLower(s), "authorization") {
		t.Errorf("summary missing fix guidance: %q", s)
	}
	if s, _ := rem["patch"].(string); !strings.Contains(s, "OwnerID") {
		t.Errorf("patch stub missing: %q", s)
	}

	// Attached to the finding in the DB.
	stored, err := db.GetFindingRemediation(id)
	if err != nil {
		t.Fatalf("GetFindingRemediation: %v", err)
	}
	if stored == nil {
		t.Fatal("remediation not attached to the finding")
	}
	if stored.Class != "idor" || stored.PRState != db.RemediationDraft || stored.FindingID != id {
		t.Errorf("stored draft wrong: %+v", stored)
	}

	// A missing finding is a clean error, not a panic.
	if res := mcpCallTool("fix_pr", map[string]any{"action": "draft", "finding_id": float64(999999)}); res["isError"] != true {
		t.Errorf("draft on a missing finding should error: %v", res)
	}
}

// TestFixPROpenGated: opening a PR is refused unless the program has a
// configured repo AND confirm=true. The push seam is only reached when both
// hold; a stub proves the gate without any network.
func TestFixPROpenGated(t *testing.T) {
	setupCredsTestDB(t)
	id := seedFixPRFinding(t, "SQL injection in /search", "nuclei", "h1", "acme")

	// Stub the outward push so the one allowed call is observable and offline.
	var pushed int
	orig := fixPRPush
	fixPRPush = func(repo fixPRRepo, title, body, branch string) (string, error) {
		pushed++
		if repo.Repo != "acme/webapp" {
			t.Errorf("push went to the wrong repo: %q", repo.Repo)
		}
		return "https://github.com/acme/webapp/pull/1", nil
	}
	t.Cleanup(func() { fixPRPush = orig })

	// (a) no repo, no confirm → gated, no push.
	out := fixPRResultMap(t, mcpCallTool("fix_pr", map[string]any{"action": "open", "finding_id": float64(id)}))
	if out["pushed"] != false || out["gated"] != true {
		t.Errorf("no repo/no confirm must be gated: %v", out)
	}

	// (b) no repo, confirm=true → still gated (repo missing).
	out = fixPRResultMap(t, mcpCallTool("fix_pr", map[string]any{"action": "open", "finding_id": float64(id), "confirm": true}))
	if out["pushed"] != false || out["gated"] != true {
		t.Errorf("confirm without a repo must be gated: %v", out)
	}

	// Configure the program's repo.
	if res := mcpCallTool("fix_pr", map[string]any{"action": "set_repo", "platform": "h1", "program": "acme", "repo": "acme/webapp"}); res["isError"] == true {
		t.Fatalf("set_repo errored: %v", res)
	}

	// (c) repo configured, confirm NOT passed → still gated.
	out = fixPRResultMap(t, mcpCallTool("fix_pr", map[string]any{"action": "open", "finding_id": float64(id)}))
	if out["pushed"] != false || out["gated"] != true {
		t.Errorf("repo without confirm must be gated: %v", out)
	}

	if pushed != 0 {
		t.Fatalf("push seam was called %d times while gated; must be 0", pushed)
	}

	// (d) repo configured AND confirm=true → the one allowed push happens.
	out = fixPRResultMap(t, mcpCallTool("fix_pr", map[string]any{"action": "open", "finding_id": float64(id), "confirm": true}))
	if out["pushed"] != true {
		t.Fatalf("repo+confirm should push: %v", out)
	}
	if pushed != 1 {
		t.Errorf("push seam called %d times, want exactly 1", pushed)
	}
	rem, _ := out["remediation"].(map[string]any)
	if rem["pr_state"] != db.RemediationPROpen || rem["pr_url"] == "" {
		t.Errorf("after push pr_state/pr_url wrong: %v", rem)
	}
	stored, _ := db.GetFindingRemediation(id)
	if stored == nil || stored.PRState != db.RemediationPROpen || stored.Repo != "acme/webapp" {
		t.Errorf("push state not persisted: %+v", stored)
	}
}

// TestFixPRAdminOnly: a member MCP token can neither list nor call fix_pr; an
// admin token can.
func TestFixPRAdminOnly(t *testing.T) {
	// Classification: exactly admin-only.
	if mcpMemberTools["fix_pr"] {
		t.Error("fix_pr must not be on the member allowlist")
	}
	if _, ok := mcpAdminOnlyTools["fix_pr"]; !ok {
		t.Error("fix_pr must be classified admin-only")
	}
	if mcpToolAllowed(mcpRoleMember, "fix_pr") {
		t.Error("member must not be allowed to call fix_pr")
	}
	if !mcpToolAllowed(mcpRoleAdmin, "fix_pr") {
		t.Error("admin must be allowed to call fix_pr")
	}

	r, adminTok := mcpTestSetup(t)
	id := seedFixPRFinding(t, "XSS in profile bio", "nuclei", "h1", "acme")
	_, memberTok := mcpMemberIssue(t, "teammate agent")

	// Member tools/list does not advertise fix_pr.
	_, out := mcpCall(t, r, memberTok, "tools/list", map[string]any{}, 1)
	for _, tl := range out["result"].(map[string]any)["tools"].([]any) {
		if tl.(map[string]any)["name"] == "fix_pr" {
			t.Error("member tools/list exposes fix_pr")
		}
	}

	// Member tools/call is refused.
	_, out = mcpCall(t, r, memberTok, "tools/call",
		map[string]any{"name": "fix_pr", "arguments": map[string]any{"action": "draft", "finding_id": float64(id)}}, 2)
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), "not available to this MCP token") {
		t.Errorf("member fix_pr call not refused: %s", b)
	}
	if rem, _ := db.GetFindingRemediation(id); rem != nil {
		t.Error("a refused member call must not attach a draft")
	}

	// Admin tools/call works and attaches the draft.
	_, out = mcpCall(t, r, adminTok, "tools/call",
		map[string]any{"name": "fix_pr", "arguments": map[string]any{"action": "draft", "finding_id": float64(id)}}, 3)
	if res, _ := out["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Fatalf("admin fix_pr call failed: %v", out)
	}
	if rem, _ := db.GetFindingRemediation(id); rem == nil {
		t.Error("admin fix_pr draft not attached")
	}
}
