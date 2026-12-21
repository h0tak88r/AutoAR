package hunt

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// fakeDriver is an injectable SignupDriver: it never touches a browser. It
// returns a configured outcome and counts how many times it was called, so a
// test can assert the cap gate rejects the 6th request BEFORE a signup attempt.
type fakeDriver struct {
	status ProvisionStatus
	err    error
	calls  int
	seq    int
}

func (f *fakeDriver) Signup(_ context.Context, req SignupRequest) (SignupResult, error) {
	f.calls++
	if f.err != nil {
		return SignupResult{}, f.err
	}
	switch f.status {
	case ProvisionCreated:
		f.seq++
		return SignupResult{
			Status: ProvisionCreated,
			Login:  fmt.Sprintf("acct%d@t.example", f.seq),
			Secret: fmt.Sprintf("secret-%d", f.seq),
			// a real signup URL the driver observed
			LoginURL: "https://" + req.Host + "/login",
		}, nil
	case ProvisionNeedsOperator:
		return SignupResult{Status: ProvisionNeedsOperator, Challenge: "hCaptcha on the signup form"}, nil
	default:
		return SignupResult{Status: f.status}, nil
	}
}

// allowSensitive flips the AUTOAR_HUNT_ALLOW_SENSITIVE unlock the gate reads,
// restoring the real lookup afterwards.
func allowSensitive(t *testing.T, on bool) {
	t.Helper()
	prev := envLookup
	envLookup = func(k string) string {
		if on && k == AllowSensitiveEnv {
			return "1"
		}
		return ""
	}
	t.Cleanup(func() { envLookup = prev })
}

// provReadyRun builds a run with the gmail_create_account connector enabled and
// per-run operator approval granted — every gate except the one under test.
func provReadyRun(t *testing.T) string {
	t.Helper()
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	enableConnector(t, run.ID, CapGmailCreateAcct)
	if err := ApproveProvisioning(run.ID, "tester", "unit test"); err != nil {
		t.Fatal(err)
	}
	return run.ID
}

// inScopeAlways / inScopeNever are scope seams for tests.
func inScopeAlways(string) (bool, string) { return true, "" }
func inScopeNever(string) (bool, string)  { return false, "out of scope (test)" }

func gateOf(t *testing.T, err error) string {
	t.Helper()
	var ge *GateError
	if !errors.As(err, &ge) {
		t.Fatalf("expected a *GateError, got %v", err)
	}
	return ge.Gate
}

// Gate 1: disabled by default — with no AUTOAR_HUNT_ALLOW_SENSITIVE the adapter
// refuses and never drives a signup.
func TestProvisionDisabledByDefault(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, false)
	runID := provReadyRun(t)
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	_, err := p.Provision(context.Background(), ProvisionRequest{RunID: runID, Host: "app.example.com", Role: "attacker"})
	if g := gateOf(t, err); g != "disabled" {
		t.Fatalf("want gate=disabled, got %q (err=%v)", g, err)
	}
	if drv.calls != 0 {
		t.Fatalf("driver must not run when disabled; calls=%d", drv.calls)
	}
}

// Gate 3: explicit per-run operator approval is required.
func TestProvisionRequiresApproval(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	enableConnector(t, run.ID, CapGmailCreateAcct)
	// deliberately NOT approved
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	_, err = p.Provision(context.Background(), ProvisionRequest{RunID: run.ID, Host: "app.example.com", Role: "attacker"})
	if g := gateOf(t, err); g != "approval" {
		t.Fatalf("want gate=approval, got %q (err=%v)", g, err)
	}
	if drv.calls != 0 {
		t.Fatalf("driver must not run without approval; calls=%d", drv.calls)
	}
}

// Gate 4: the target must be in scope.
func TestProvisionRequiresInScope(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	runID := provReadyRun(t)
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeNever}

	_, err := p.Provision(context.Background(), ProvisionRequest{RunID: runID, Host: "app.example.com", Role: "attacker"})
	if g := gateOf(t, err); g != "scope" {
		t.Fatalf("want gate=scope, got %q (err=%v)", g, err)
	}
	if drv.calls != 0 {
		t.Fatalf("driver must not run when out of scope; calls=%d", drv.calls)
	}
}

// Gate 5: the hard cap — the 6th request for a target/run is rejected, before a
// signup is attempted. This is what keeps it "a handful, not mass creation."
func TestProvisionCapEnforced(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	runID := provReadyRun(t)
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	for i := 0; i < MaxTestAccountsPerRun; i++ {
		res, err := p.Provision(context.Background(), ProvisionRequest{RunID: runID, Host: "app.example.com", Role: "attacker"})
		if err != nil {
			t.Fatalf("provision %d should succeed: %v", i+1, err)
		}
		if res.Status != ProvisionCreated {
			t.Fatalf("provision %d: want created, got %q", i+1, res.Status)
		}
	}
	// 6th request → rejected by the cap.
	_, err := p.Provision(context.Background(), ProvisionRequest{RunID: runID, Host: "app.example.com", Role: "attacker"})
	if g := gateOf(t, err); g != "cap" {
		t.Fatalf("want gate=cap on the 6th, got %q (err=%v)", g, err)
	}
	if drv.calls != MaxTestAccountsPerRun {
		t.Fatalf("driver must run exactly %d times (6th rejected before signup); calls=%d", MaxTestAccountsPerRun, drv.calls)
	}
	n, err := db.CountProvisionedTestAccounts("app.example.com", runID, ProvisionSource)
	if err != nil {
		t.Fatal(err)
	}
	if n != MaxTestAccountsPerRun {
		t.Fatalf("want %d provisioned accounts stored, got %d", MaxTestAccountsPerRun, n)
	}
}

// A CAPTCHA / bot challenge PAUSES: the adapter surfaces needs_operator, solves
// nothing, stores nothing, and does not consume the cap budget.
func TestProvisionCaptchaPauses(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	runID := provReadyRun(t)
	drv := &fakeDriver{status: ProvisionNeedsOperator}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	res, err := p.Provision(context.Background(), ProvisionRequest{RunID: runID, Host: "app.example.com", Role: "attacker"})
	if err != nil {
		t.Fatalf("a CAPTCHA pause is not an error: %v", err)
	}
	if res.Status != ProvisionNeedsOperator {
		t.Fatalf("want needs_operator, got %q", res.Status)
	}
	if res.Challenge == "" {
		t.Error("needs_operator must name the challenge for the operator to clear")
	}
	if res.AccountID != 0 {
		t.Error("a paused signup must not store an account")
	}
	// Nothing stored, cap not consumed.
	n, err := db.CountProvisionedTestAccounts("app.example.com", runID, ProvisionSource)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("a CAPTCHA pause must store nothing and consume no budget; count=%d", n)
	}
	_, total, err := db.ListTargetTestAccounts(db.TestAccountFilter{Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 {
		t.Fatalf("no test account should exist after a pause; total=%d", total)
	}
}

// A successful provision stores the login in test_accounts (password reveal-only
// and never echoed in the result), stamped so the cap can count it.
func TestProvisionStoresLoginInTestAccounts(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	runID := provReadyRun(t)
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	res, err := p.Provision(context.Background(), ProvisionRequest{
		RunID: runID, Host: "app.example.com", Role: "victim", Note: "org owner",
	})
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	if res.Status != ProvisionCreated || res.AccountID == 0 {
		t.Fatalf("want created with an account id, got %+v", res)
	}

	a, err := db.GetTargetTestAccount(res.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Login != "acct1@t.example" {
		t.Errorf("stored login mismatch: %q", a.Login)
	}
	if a.Secret != "secret-1" {
		t.Errorf("password must be stored (reveal-only), got %q", a.Secret)
	}
	if a.Role != "victim" {
		t.Errorf("role not stored: %q", a.Role)
	}
	if a.Host != "app.example.com" {
		t.Errorf("host not stored: %q", a.Host)
	}
	if a.Source != ProvisionSource || a.Session != runID {
		t.Errorf("row must be stamped source=%q session=%q, got source=%q session=%q", ProvisionSource, runID, a.Source, a.Session)
	}
	if a.LoginURL == "" {
		t.Error("login_url should be stored")
	}
	// The password must never be echoed back in the provision result. The result
	// type has no secret field — this asserts the login is present but is a
	// reminder that the secret stays in the reveal-only store.
	if res.Login != a.Login {
		t.Errorf("result login %q != stored login %q", res.Login, a.Login)
	}
}

// The approval helpers grant, report and withdraw per-run approval.
func TestProvisioningApprovalHelpers(t *testing.T) {
	newTestDB(t)
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := ProvisioningApproval(run.ID); ok {
		t.Fatal("a fresh run must not be approved")
	}
	if err := ApproveProvisioning(run.ID, "alice", "idor test"); err != nil {
		t.Fatal(err)
	}
	ok, by, err := ProvisioningApproval(run.ID)
	if err != nil || !ok {
		t.Fatalf("run should be approved, got ok=%v err=%v", ok, err)
	}
	if by == "" {
		t.Error("approval should record who approved")
	}
	// Re-approving replaces, not duplicates.
	if err := ApproveProvisioning(run.ID, "bob", ""); err != nil {
		t.Fatal(err)
	}
	ins, _ := db.ListRunInputs(run.ID, db.InputNote)
	n := 0
	for _, in := range ins {
		if in.Name == provisionApprovalInput {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("approval should be a single record, found %d", n)
	}
	if err := RevokeProvisioning(run.ID); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := ProvisioningApproval(run.ID); ok {
		t.Fatal("approval should be withdrawn after revoke")
	}

	// Approving an unknown run is refused.
	if err := ApproveProvisioning("run_does_not_exist", "x", ""); err == nil {
		t.Error("approving an unknown run should fail")
	}
}

// Status reports the gate ladder for a run without provisioning anything.
func TestProvisionerStatus(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	runID := provReadyRun(t)
	p := &Provisioner{Driver: &fakeDriver{status: ProvisionCreated}, InScope: inScopeAlways}

	st, err := p.Status(runID, "")
	if err != nil {
		t.Fatal(err)
	}
	if !st.EnvUnlocked || !st.Connector || !st.Approved || !st.InScope {
		t.Fatalf("all gates should be satisfied: %+v", st)
	}
	if st.Cap != MaxTestAccountsPerRun || st.Remaining != MaxTestAccountsPerRun || st.Provisioned != 0 {
		t.Fatalf("cap budget wrong: %+v", st)
	}
	if !st.Ready || st.Blocked != "" {
		t.Fatalf("status should be ready: %+v", st)
	}

	// Revoke approval → not ready, blocked on approval.
	if err := RevokeProvisioning(runID); err != nil {
		t.Fatal(err)
	}
	st, err = p.Status(runID, "")
	if err != nil {
		t.Fatal(err)
	}
	if st.Ready || st.Approved {
		t.Fatalf("status should not be ready after revoke: %+v", st)
	}
	if st.Blocked == "" {
		t.Error("status should name the blocking gate")
	}
}
