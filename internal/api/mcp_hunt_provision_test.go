package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hunt"
)

// stubSignupDriver is a browser-free SignupDriver so the MCP control surface can
// be tested without driving a real signup.
type stubSignupDriver struct {
	status hunt.ProvisionStatus
	seq    int
}

func (d *stubSignupDriver) Signup(_ context.Context, req hunt.SignupRequest) (hunt.SignupResult, error) {
	if d.status == hunt.ProvisionNeedsOperator {
		return hunt.SignupResult{Status: hunt.ProvisionNeedsOperator, Challenge: "reCAPTCHA on signup"}, nil
	}
	d.seq++
	return hunt.SignupResult{
		Status:   hunt.ProvisionCreated,
		Login:    fmt.Sprintf("mcp%d@t.example", d.seq),
		Secret:   "pw",
		LoginURL: "https://" + req.Host + "/login",
	}, nil
}

// provision_accounts is admin-only, and the approve → status → run flow works
// end to end through the MCP endpoint with a browser-free driver.
func TestMCPProvisionAccountsAdminGatedAndFlow(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	t.Setenv("AUTOAR_HUNT_ALLOW_SENSITIVE", "1")

	// Admin-only: a member token can neither list nor call it.
	_, memberTok := mcpMemberIssue(t, "prov-member")
	_, out := mcpCall(t, r, memberTok, "tools/call",
		map[string]any{"name": "provision_accounts", "arguments": map[string]any{"action": "status", "run_id": "x"}}, 1)
	if text, isErr := mcpRPCText(t, out); !isErr || !strings.Contains(text, "not available") {
		t.Fatalf("member must be refused provision_accounts, got isErr=%v text=%s", isErr, text)
	}
	_, lst := mcpCall(t, r, memberTok, "tools/list", map[string]any{}, 2)
	for _, tl := range lst["result"].(map[string]any)["tools"].([]any) {
		if tl.(map[string]any)["name"] == "provision_accounts" {
			t.Fatal("provision_accounts must not be listed for a member token")
		}
	}

	// Wire a browser-free provisioner that treats the target as in scope.
	prev := huntProvisioner
	huntProvisioner = func() *hunt.Provisioner {
		return &hunt.Provisioner{Driver: &stubSignupDriver{status: hunt.ProvisionCreated}, InScope: func(string) (bool, string) { return true, "" }}
	}
	t.Cleanup(func() { huntProvisioner = prev })

	run, err := db.CreateRun(db.HuntRun{Target: "captcha.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddRunInput(db.HuntRunInput{RunID: run.ID, Kind: db.InputConnector, Name: hunt.CapGmailCreateAcct, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	admin := func(args map[string]any, id int) (string, bool) {
		_, o := mcpCall(t, r, adminTok, "tools/call", map[string]any{"name": "provision_accounts", "arguments": args}, id)
		return mcpRPCText(t, o)
	}

	// run before approval → refused by the approval gate (not provisioned).
	if text, isErr := admin(map[string]any{"action": "run", "run_id": run.ID, "host": "flow.example.test", "role": "attacker"}, 3); !isErr || !strings.Contains(text, "approval") {
		t.Fatalf("run before approval must hit the approval gate, got isErr=%v text=%s", isErr, text)
	}

	// approve.
	if text, isErr := admin(map[string]any{"action": "approve", "run_id": run.ID, "approver": "tester"}, 4); isErr || !strings.Contains(text, "approved") {
		t.Fatalf("approve: isErr=%v text=%s", isErr, text)
	}

	// status → ready.
	if text, isErr := admin(map[string]any{"action": "status", "run_id": run.ID}, 5); isErr || !strings.Contains(text, "\"ready\": true") {
		t.Fatalf("status should be ready, got isErr=%v text=%s", isErr, text)
	}

	// run → provisions and stores one account.
	if text, isErr := admin(map[string]any{"action": "run", "run_id": run.ID, "host": "flow.example.test", "role": "victim"}, 6); isErr || !strings.Contains(text, "provisioned test account") {
		t.Fatalf("run: isErr=%v text=%s", isErr, text)
	}
	_, total, err := db.ListTargetTestAccounts(db.TestAccountFilter{Target: "flow.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("want 1 stored test account, got %d", total)
	}

	// revoke.
	if text, isErr := admin(map[string]any{"action": "revoke", "run_id": run.ID}, 7); isErr || !strings.Contains(text, "withdrew") {
		t.Fatalf("revoke: isErr=%v text=%s", isErr, text)
	}
}

// Over MCP, a CAPTCHA pauses: needs_operator is surfaced, nothing is stored.
func TestMCPProvisionAccountsCaptchaPauses(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	t.Setenv("AUTOAR_HUNT_ALLOW_SENSITIVE", "1")

	prev := huntProvisioner
	huntProvisioner = func() *hunt.Provisioner {
		return &hunt.Provisioner{Driver: &stubSignupDriver{status: hunt.ProvisionNeedsOperator}, InScope: func(string) (bool, string) { return true, "" }}
	}
	t.Cleanup(func() { huntProvisioner = prev })

	run, err := db.CreateRun(db.HuntRun{Target: "captcha.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddRunInput(db.HuntRunInput{RunID: run.ID, Kind: db.InputConnector, Name: hunt.CapGmailCreateAcct, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := hunt.ApproveProvisioning(run.ID, "tester", ""); err != nil {
		t.Fatal(err)
	}

	_, o := mcpCall(t, r, adminTok, "tools/call",
		map[string]any{"name": "provision_accounts", "arguments": map[string]any{"action": "run", "run_id": run.ID, "host": "captcha.example.test", "role": "attacker"}}, 1)
	text, isErr := mcpRPCText(t, o)
	if isErr {
		t.Fatalf("a CAPTCHA pause is not an error: %s", text)
	}
	if !strings.Contains(text, "PAUSED") || !strings.Contains(strings.ToLower(text), "operator") {
		t.Fatalf("expected a needs-operator pause, got %s", text)
	}
	_, total, err := db.ListTargetTestAccounts(db.TestAccountFilter{Target: "captcha.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 {
		t.Fatalf("a paused signup must store nothing, got %d accounts", total)
	}
}
